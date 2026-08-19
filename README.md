# trasher

`trasher` is a forensic file-carving CLI. It excavates **deleted** files from
a raw disk device or a disk image by scanning the raw bytes for file
signatures ("magic numbers") -- completely independent of whatever
filesystem was on the disk. This is what lets it recover files whose
directory entries, filenames, and metadata are already gone: as long as the
file's *content* hasn't been overwritten yet, its signature is still
sitting there in unallocated space, and `trasher` finds it.

## What it is (and isn't)

`trasher` is a **signature carver**. It recovers file *content* from
unallocated space. It does **not** and **cannot**:

- Recover the original filename, path, or timestamps of a deleted file --
  none of that survives once the filesystem's metadata is gone. Carved
  files are written out with generic names based on the offset they were
  found at.
- Reassemble **fragmented** files. If a file's blocks were not stored
  contiguously on disk (common on a disk that has seen a lot of write
  activity, or with large files on a fragmented filesystem), `trasher` will
  carve from the header up to either a footer match or a size cap -- if the
  file was fragmented, the recovered bytes after the fragmentation point
  belong to whatever data physically follows on disk, not the original
  file. The result will be partial or corrupt past that point.
- Guarantee that a hit is a genuinely recoverable file at all. Signature
  matching produces false positives, and even a real header match can point
  at a file that was already partially overwritten. Formats that record
  their own length in the header (BMP, SQLite) are validated and cut to
  their exact size, which removes almost all noise for those types; formats
  identified only by a short magic number and bounded by a size cap are
  inherently noisier.

In short: the shorter the time since deletion, and the less the disk has
been written to since, the better your odds. A newly-deleted file on an
otherwise idle disk has an excellent chance of being fully recoverable.
A file deleted weeks ago on a disk that's been in daily use since is much
less likely to still be intact -- its blocks may already have been reused.

## Install

Via [ownbox](https://github.com/BogdanStamenovic/ownbox):

```sh
ownbox install trasher
```

Manually, from a checkout of this repository:

```sh
python -m venv .venv
.venv/bin/pip install -e .
```

This installs the `trasher` console script into `.venv/bin/`. `trasher` has
zero runtime dependencies (standard library only).

## Usage

List supported signatures:

```sh
trasher types
```

Scan a disk image (read-only, writes nothing):

```sh
trasher scan disk.img --types jpg,png,pdf
trasher scan disk.img --offset 1M --end 2G --json > hits.jsonl
```

Carve recovered files out of an image into a directory:

```sh
trasher carve disk.img -o ./recovered --types jpg,png
```

Scanning or carving a **raw block device** requires root, since reading
raw device nodes is a privileged operation on every supported platform:

```sh
sudo trasher scan /dev/sdb1
sudo trasher carve /dev/sdb1 -o /mnt/other-disk/recovered
```

`--offset`, `--end`, and `--max-size` accept plain byte counts or values
with a `K`/`M`/`G` suffix (binary, e.g. `10M` = 10 * 1024 * 1024 bytes).

### `--near FOLDER`: scan only where a folder used to live (Linux only)

A deleted file has no directory entry, so it can't be located by path --
but filesystems tend to allocate a file's blocks near its directory, so
the *surviving* files in a folder reveal which physical regions of the
partition that folder occupies. `--near FOLDER` maps those regions (via
the `FIEMAP` ioctl on the folder's own files, no root required) and scans
only them, instead of the whole device:

```sh
sudo trasher scan --near /mnt/hdd/Arch/permadel --types jpg,pdf
sudo trasher carve --near ~/Documents -o /mnt/other-disk/recovered
```

`--near` derives the source device automatically, so it's used instead of
(never together with) the positional `source`; `--offset`/`--end` are
ignored (and warned about) when `--near` is given, since the region set
already bounds the scan. `--margin N` (default `64M`) pads each
surviving-file extent before merging adjacent ones into a region -- a
larger margin covers more ground around each file at the cost of reading
more data.

Before scanning, `trasher` prints a summary of what it derived, e.g.:

```
near: /mnt/hdd/Arch/permadel -> /dev/sda3 | 3535 region(s), 548.7M of 930.9G (0.06%) | margin 64.0M
```

This was measured on a real 930.9G NTFS filesystem holding 115.6M of live
data across 3529 files: with the default 64M margin, `--near` reduced the
amount of data that needed scanning to 0.06% of the disk (548.7M instead
of 930.9G) -- about **1700x less to read** -- while still finding the same
files a full-disk scan would in that neighbourhood. The region count is
high because subtracting the still-allocated blocks splits the
neighbourhood into many small unallocated gaps; that is the point, since
those gaps are exactly where deleted data survives. A naive "just take the min/max offset the folder's files
span" bounding box, by contrast, covered 41% of that same disk and would
have offered no real speedup; merging extents into tight regions (and
subtracting back out the still-live blocks that already hold surviving
files) is what makes this useful.

**This is a locality heuristic, not a guarantee.** It finds deleted files
that lived physically *near* the folder's surviving files, which is
usually -- but not always -- where they still are. A folder every one of
whose files has since been deleted has nothing left to map, so `--near`
has no surviving extents to work from and will refuse to run; in that
case, fall back to a full scan. A larger `--margin` trades scan speed for
broader coverage around each surviving file.

`trasher scan --json` prints one JSON object per hit (JSON Lines), one per
line, to stdout, so it composes cleanly with `jq`, `grep`, etc. Progress
and diagnostics always go to stderr, never stdout, so piping stdout stays
clean.

## Critical safety workflow

**Read this before running `trasher` against a real disk.**

1. **Unmount the target device first.** Carving from a live, mounted
   filesystem while it's still being written to (even by background
   processes like a journal, swap, or a browser cache) actively destroys
   the unallocated space you're trying to recover data from, and can shift
   data mid-scan.
2. **Prefer working from a `dd` image, not the live device.** Make a
   bit-for-bit copy first:

   ```sh
   sudo dd if=/dev/sdb1 of=/path/on/another/disk/disk.img bs=4M status=progress
   ```

   Then run `trasher` against `disk.img`. This way, if anything goes
   wrong (a bug, a bad command, a power loss), you still have the original
   device untouched and can start over from the image, or make a fresh one.
3. **Always write recovered output to a *different* physical disk** than
   the one you're scanning. Writing carved files back onto the source disk
   can overwrite the very unallocated blocks you haven't carved yet, and
   permanently destroys any chance of recovering that data. `trasher carve`
   actively refuses to write into an output directory that lives on the
   same device/filesystem as the source, unless you pass
   `--unsafe-same-device` (which prints a loud warning and should only be
   used if you fully understand and accept the risk). On Linux this check
   resolves both sides down to real block devices via sysfs, so it also
   catches the partition case -- carving `/dev/sda` while writing to a
   filesystem mounted on `/dev/sda3` is refused, and the error names the
   shared disk. Where that mapping isn't available (non-Linux, or
   filesystems that don't report a usable `st_dev`) it falls back to a
   plain same-filesystem comparison.
4. **The more the disk is used after deletion, the worse your odds.** Every
   write to the disk after a file is deleted is a chance for the
   filesystem to reuse those blocks for something else, at which point the
   original data is gone for good, tool or no tool. If you know you need
   to recover something, stop using that disk immediately and image it as
   soon as possible.

## Development

```sh
python -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/python -m pytest
.venv/bin/ruff check .
.venv/bin/mypy src/trasher
```

## License

MIT. See `LICENSE`.
