#!/usr/bin/env python3
import argparse
import errno
import hashlib
import os
import pathlib
import struct
import sys

from fcntl import ioctl


_FICLONERANGE = 0x4020940d
_FILE_CLONE_RANGE_T = struct.Struct("=qQQQ")

def file_clone_range(src_fd: int, dst_fd: int, length: int, *, src_offset: int, dst_offset: int):
    try:
        ioctl(dst_fd, _FICLONERANGE, _FILE_CLONE_RANGE_T.pack(src_fd, src_offset, length, dst_offset))
    except OSError as e:
        if not e.errno in (errno.EXDEV, errno.EBADF, errno.EOPNOTSUPP):
            raise
        raise NotImplementedError("cloning data ranges from <src_fd> to <dst_fd> doesn't appear to be supported") from e


class VmaHeader():
    def __init__(self, fo, skip_hash):
        FIXED_SIZE_HEADER = 12288
        data = fo.read(FIXED_SIZE_HEADER)
        assert len(data) == FIXED_SIZE_HEADER, f"{len(data)} != {FIXED_SIZE_HEADER}"

        # 0 -  3:   magic
        #     VMA magic string ("VMA\x00")
        magic = data[0:4]
        assert magic == b'VMA\0'

        # 4 -  7:   version
        #     Version number (valid value is 1)
        version = int.from_bytes(data[4:8], 'big')
        assert version == 1

        # 8 - 23:   uuid
        #     Unique ID, Same uuid is used to mark extents.
        self.uuid = data[8:24]

        # 24 - 31:   ctime
        #     Backup time stamp (seconds since epoch)
        self.ctime = int.from_bytes(data[24:32], 'big')

        # 32 - 47:   md5sum
        #     Header checksum (from byte 0 to header_size). This field
        #     is filled with zero to generate the checksum.
        self.md5sum = data[32:48]

        # 48 - 51:   blob_buffer_offset
        #     Start of blob buffer (multiple of 512)
        self.blob_buffer_offset = int.from_bytes(data[48:52], 'big')
        assert self.blob_buffer_offset % 512 == 0

        # 52 - 55:   blob_buffer_size
        #     Size of blob buffer
        self.blob_buffer_size = int.from_bytes(data[52:56], 'big')

        # 56 - 59:   header_size
        #     Overall size of this header (multiple of 512)
        self.header_size = int.from_bytes(data[56:60], 'big')

        assert self.header_size % 512 == 0
        assert self.header_size > FIXED_SIZE_HEADER
        data += fo.read(self.header_size - len(data))
        assert len(data) == self.header_size, f"{len(data)} != {self.header_size}"

        # 12288 - header_size: Blob buffer (read before preceding fields because those refer to this buffer)
        blob_buffer = memoryview(data)[self.blob_buffer_offset : self.blob_buffer_offset + self.blob_buffer_size]
        assert len(blob_buffer) == self.blob_buffer_size, f"{len(blob_buffer_size)} != {self.blob_buffer_size}"

        # There's a single padding byte at the beginning of the blob buffer
        # to ensure blob indexes are never zero
        blob_pos = 1
        # since byte-wise offsets are used to address the blob buffer, the
        # blob metadata is stored in a hashmap, with the offsets as the keys
        blobs = {}
        while blob_pos < len(blob_buffer):
            # the size of a blob is a two-byte int in LITTLE endian
            # source: original c code of vma-reader
            #    uint32_t size = vmar->head_data[bstart] +
            #        (vmar->head_data[bstart+1] << 8);
            BLOB_SIZE_FIELD_SIZE = 2
            assert len(blob_buffer) >= blob_pos + BLOB_SIZE_FIELD_SIZE

            blob_offset = blob_pos
            blob_size = int.from_bytes(blob_buffer[blob_pos : blob_pos + BLOB_SIZE_FIELD_SIZE], 'little')
            blob_pos += BLOB_SIZE_FIELD_SIZE

            assert len(blob_buffer) >= blob_pos + blob_size
            blobs[blob_offset] = blob_buffer[blob_pos : blob_pos + blob_size]
            blob_pos += blob_size

        # 60 - 2043: reserved

        # 2044 - 3067: uint32_t config_names[256]
        #     Offsets into blob_buffer table
        # 3068 - 4091: uint32_t config_data[256]
        #     Offsets into blob_buffer table
        UINT32_SIZE = 4
        NAME_START = 2044
        DATA_START = 3068
        self.config = {}
        for i in range(256):
            # Configs in VMA are composed of two blobs. One specifies the config's
            # filename and the other contains the config's content.
            # The filename seems to be a null-terminated string, while the content is not
            # terminated.

            name_idx = int.from_bytes(data[NAME_START + UINT32_SIZE*i: NAME_START + UINT32_SIZE*(i+1)], 'big')
            data_idx = int.from_bytes(data[DATA_START + UINT32_SIZE*i: DATA_START + UINT32_SIZE*(i+1)], 'big')
            if name_idx == 0:
                continue

            name_idx = bytes(blobs[name_idx])
            # interpret filename as a null-terminated utf-8 string
            name_idx = name_idx.split(b'\0')[0].decode('utf-8')

            self.config[name_idx] = bytes(blobs[data_idx])

        # 4092 - 4095: reserved

        # 4096 - 12287: VmaDeviceInfoHeader dev_info[256]
        #     The offset in this table is used as 'dev_id' inside
        #     the data streams.
        self.dev_info = {}
        DEV_START = 4096
        for dev_id, offset in enumerate(range(DEV_START, DEV_START + 256*VmaDeviceInfoHeader.TYPE_SIZE, VmaDeviceInfoHeader.TYPE_SIZE)):
            dev_info = VmaDeviceInfoHeader(data[offset : offset + VmaDeviceInfoHeader.TYPE_SIZE], blobs)
            if dev_info.device_size <= 0:
                continue
            self.dev_info[dev_id] = dev_info

        # reread the header and generate a md5 checksum of the data
        if skip_hash:
            self.generated_md5sum = None
        else:
            h = hashlib.md5()
            h.update(data[:32])
            h.update(b'\0' * 16)
            h.update(data[48:])
            self.generated_md5sum = h.digest()


class VmaDeviceInfoHeader():
    TYPE_SIZE = 32

    def __init__(self, data, blob_buffer):
        assert len(data) == self.TYPE_SIZE, f"{len(data)} != {self.TYPE_SIZE}"

        # 0 -  3:   devive name (offsets into blob_buffer table)
        self.device_name = int.from_bytes(data[0:4], 'big')

        # 4 -  7:   reserved

        # 8 - 15:   device size in bytes
        self.device_size = int.from_bytes(data[8:16], 'big')

        # 16 - 31:   reserved

        # post processing
        if self.device_name == 0:
            self.name = None
        else:
            name = bytes(blob_buffer[self.device_name])
            self.name = name.split(b'\0')[0].decode('utf-8')


class VmaExtentHeader():
    TYPE_SIZE = 512

    def __init__(self, data, vma_header, skip_hash):
        assert len(data) == self.TYPE_SIZE, f"{len(data)} != {self.TYPE_SIZE}"

        # 0 -  3:   magic
        #     VMA extent magic string ("VMAE")
        magic = data[0:4]
        assert magic == b'VMAE'

        # 4 -  5:   reserved

        # 6 -  7:   block_count
        #     Overall number of contained 4K block
        self.block_count = int.from_bytes(data[6:8], 'big')

        # 8 - 23:   uuid
        #     Unique ID, Same uuid as used in the VMA header.
        self.uuid = data[8:24]

        # 24 - 39:   md5sum
        #     Header checksum (from byte 0 to header_size). This field
        #     is filled with zero to generate the checksum.
        self.md5sum = data[24:40]

        # 40 - 511:   blockinfo[59]
        self.blockinfo = []
        BLOCK_START = 40
        for i in range(BLOCK_START, BLOCK_START + 59*Blockinfo.TYPE_SIZE, Blockinfo.TYPE_SIZE):
            self.blockinfo.append(Blockinfo(data[i : i + Blockinfo.TYPE_SIZE], vma_header))

        if skip_hash:
            self.generated_md5sum = None
        else:
            h = hashlib.md5()
            h.update(data[0:24])
            h.update(b'\0' * 16)
            h.update(data[40:])
            self.generated_md5sum = h.digest()


class Blockinfo():
    CLUSTER_SIZE = 65536
    TYPE_SIZE = 8

    def __init__(self, data, vma_header):
        assert len(data) == self.TYPE_SIZE, f"{len(data)} != {self.TYPE_SIZE}"

        self.__vma_header = vma_header

        # 0 - 1:   mask
        self.mask = int.from_bytes(data[0:2], 'big')

        # 2:   reserved

        # 3:   dev_id
        #    Device ID (offset into dev_info table)
        self.dev_id = int.from_bytes(data[3:4], 'big')

        # 4 - 7:   cluster_num
        self.cluster_num = int.from_bytes(data[4:8], 'big')


def extract_configs(args, vma_header):
    if args.verbose: print('extracting configs...', file=sys.stderr)

    for config_name, config_data in vma_header.config.items():
        if args.verbose: print(f'{config_name}...', end='', file=sys.stderr)

        with open(os.path.join(args.destination, config_name), 'wb') as config_fo:
            config_fo.write(config_data)

        if args.verbose: print(' OK', file=sys.stderr)


def extract(fo, args):
    os.makedirs(args.destination, exist_ok=True)

    vma_header = VmaHeader(fo, args.skip_hash)

    # check the md5 checksum given in the header with the value calculated from
    # the file
    if vma_header.generated_md5sum is not None:
        assert vma_header.md5sum == vma_header.generated_md5sum

    extract_configs(args, vma_header)

    if args.verbose: print('extracting devices...', file=sys.stderr)

    # open file handlers for all devices within the VMA
    # so we can easily append data to arbitrary devices
    device_fos = {}
    try:
        for dev_id, dev_info in vma_header.dev_info.items():
            if args.verbose: print(dev_info.name, file=sys.stderr)
            device_fos[dev_id] = open(os.path.join(args.destination, dev_info.name), 'wb', buffering=0)
            device_fos[dev_id].truncate(dev_info.device_size)

        if args.verbose: print('this may take a while...', file=sys.stderr)

        # Assume src file supports cloning to dst until the first error proves otherwise
        src_supports_clone = True

        inpos = vma_header.header_size
        while True:
            # when there is data to read at this point, we can safely expect a full
            # extent header with additional clusters
            extent_header = fo.read(VmaExtentHeader.TYPE_SIZE)
            inpos += len(extent_header)
            if len(extent_header) < VmaExtentHeader.TYPE_SIZE and extent_header == b'\0' * len(extent_header):
                # EOF with optional padding
                break
            extent_header = VmaExtentHeader(extent_header, vma_header, args.skip_hash)
            assert vma_header.uuid == extent_header.uuid

            # check the md5 checksum given in the header with the value calculated from
            # the file
            if extent_header.generated_md5sum is not None:
                assert extent_header.md5sum == extent_header.generated_md5sum

            for blockinfo in extent_header.blockinfo:
                if blockinfo.dev_id == 0: continue

                device_fo = device_fos[blockinfo.dev_id]

                # seek to start of new cluster
                cluster_pos = device_fo.seek(blockinfo.cluster_num * Blockinfo.CLUSTER_SIZE, os.SEEK_SET)
                assert cluster_pos < vma_header.dev_info[blockinfo.dev_id].device_size

                BLOCK_SIZE = 4096
                CLONE_ALIGNMENT = 4096
                i = 0
                while i < 16:
                    # bitmask indicating for each block in this cluster whether it's got data allocated
                    # if it doesn't it's all zeroes instead and can be sparse

                    # merge blocks to copy for significant performance bump
                    j = i
                    while j < 16 and (1 << j) & blockinfo.mask:
                        j += 1
                    alloc_count = j - i

                    copy_size = alloc_count * BLOCK_SIZE
                    may_clone = inpos % CLONE_ALIGNMENT == 0 and copy_size % CLONE_ALIGNMENT == 0

                    if copy_size:
                        if src_supports_clone and may_clone:
                            # when source range is properly aligned attempt to clone it instead of
                            # copying it, this is both faster and saves a *lot* on disk space
                            try:
                                file_clone_range(src_fd=fo.fileno(), dst_fd=device_fo.fileno(), length=copy_size, src_offset=inpos, dst_offset=device_fo.tell())
                            except NotImplementedError:
                                src_supports_clone = False
                            else:
                                fo.seek(copy_size, os.SEEK_CUR)
                                device_fo.seek(copy_size, os.SEEK_CUR)
                        # purposefully NOT using 'else' to also function as an error fallback for above
                        if not (src_supports_clone and may_clone):
                            blocks = fo.read(copy_size)
                            assert len(blocks) == copy_size
                            device_fo.write(blocks)
                        inpos += copy_size

                        i += alloc_count
                    else:
                        device_fo.seek(BLOCK_SIZE, os.SEEK_CUR)

                        i += 1
    finally:
        if args.verbose: print('closing file handles...', file=sys.stderr)
        for device_fo in device_fos.values():
            device_fo.close()

    if args.verbose: print('done', file=sys.stderr)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('filename', type=str, help='VMA dump file to extract from')
    parser.add_argument('destination', type=pathlib.Path, help='name of directory to create and extract to')
    parser.add_argument('-v', '--verbose', default=False, action='store_true')
    parser.add_argument('-f', '--force', default=False, action='store_true',
            help='overwrite files in destination if they exist')
    parser.add_argument('--skip-hash', default=False, action='store_true',
            help='do not perform md5 checksum test of data')
    args = parser.parse_args()

    if args.destination.exists() and not args.force:
        print('Error! Destination path exists!', file=sys.stderr)
        return 1

    if args.filename == '-':
        fo = sys.stdin.buffer
    elif not os.path.exists(args.filename):
        print(f'Error! Source file does not exist: {args.filename}!', file=sys.stderr)
        return 1
    else:
        fo = open(args.filename, 'rb')

    try:
        extract(fo, args)
    finally:
        if args.filename != '-':
            fo.close()

    return 0

if __name__ == '__main__':
    sys.exit(main())
