# Filesystem-ZFS

## Offline engineering handbook

The [ZFS handbook](docs/ZFS.pdf) explores **Transaction groups and block pointers**. Its 35 pages include a worked image, annotated source, field tables, I/O traces, recovery exercises and a linked index.

The lab pins the provider source at [a56047581dde](https://github.com/Infiltrator-Projects/Filesystem-ZFS/tree/a56047581dde01409cd6c26bbf5b92859867c103). It exercises the stated geometry. The project’s qualification limits still apply.

Save the original PDF and extract the attached `workshop.zip`. With the Linux development tools listed in the lab, run these commands from the checkout root using a fresh study directory.

```sh
mkdir study
pdfdetach -save 1 -o study/workshop.zip docs/ZFS.pdf
cd study
unzip -q workshop.zip
sh run.sh
python3 construct.py empty
python3 construct.py example
cmp example.img specimen.img
```

The Python constructors use the recorded sector placements for this example. The separate compiled exercise calculates the layout through the formatter. Both work on new regular files without network access. See `START.txt` and `ORIGIN` in the attachment for prerequisites and source revisions.

## Mandatory original operating-system compatibility

**Modern implementation; original filesystem behaviour; complete native compatibility.** This is a binding engineering requirement for this provider, not a claim that qualification is already complete.

- The authoritative target is the original on-disk format and the original operating system(s) for each supported historical version and variant. Use original specifications, manuals, reference implementations and observed original-system behaviour; a modern driver or utility is an independent oracle, not a substitute for the original system.
- Media created or modified by the Common V2 provider must be recognised and usable by the original system, and original-system media must be usable by the provider. Verify bidirectional creation, reading, writing, modification, remounting and native checking/repair wherever applicable. For non-file formats, apply the equivalent native lifecycle and semantics.
- Preserve native signatures, structures, allocation rules, metadata, names, limits, feature flags, ordering, recovery semantics and variant boundaries. Implement every applicable original feature; do not invent unsupported features or silently substitute another format. Default to the original-compatible profile; later legitimate native variants must be explicitly selected where necessary.
- Better algorithms, caching, memory management, indexing, allocation and defragmentation are encouraged only when their externally observable behaviour and resulting media remain fully compatible. No private on-disk journals, reserved-field markers, proprietary extensions or modernised format semantics. Do not consume reserved space contrary to original rules.
- The production implementation remains the canonical Common V2 shared object; no kernel VFS/FUSE, external formatter or alternate production engine may substitute for it. External implementations may be used as independent test oracles only.
- Qualification must include original-system interoperability on genuine hardware or an authentic original OS running in emulation/virtualisation, including both media origins, native limits and variants, and applicable native recovery/maintenance. Record OS/version, geometry, exact source revision, operations, evidence and limitations. Modern-tool exchange, internal tests, packaging, and publication are separate evidence; none alone establishes original-system parity. Never weaken tests or report unsupported operations as successful.
- Treat any discovered incompatibility as a defect, even after a stable release. Keep implementation completion, original-system interoperability and release status distinct; explicitly record unverified scope and do not claim full compatibility before it is demonstrated.


## 1. Purpose and format scope

Native ZFS pool identification and a bounded offline ZPL file engine. This repository owns the format-specific implementation of `ZFS.so` for InfiltratorOS.

## 2. On-disk architecture and invariants

Physical labels, XDR configuration records, uberblocks and checksummed metadata describe pool identity. Verify SHA-256 trailers using the correct physical locations; bound all partition-relative reads. The documented probe supports 512-byte and 4 KiB transfer sectors.

## 3. Common V2 implementation and capabilities

The standalone module exposes full CORE, volume format, query, sync, metadata check, partial-publication repair, allocation reporting and relocation. Only the verified legacy SPA and ZPL v1 single-leaf, little-endian profile accepts updates. A separate read-only path walks exported single-device ZPL trees, including directory ZAPs, system attributes, embedded records and sparse files. It refuses pools requiring replay or features outside its supported set. The native probe also recognises a wider set of labels. There is no runtime OpenZFS or kernel dependency.

The writer supports label-aligned images of 128 MiB through 4 GiB, 4 KiB vdev blocks, 64 KiB data records, a root micro-ZAP with 28 ordinary file dnodes and up to 49 printable ASCII bytes per name. Memory for record checksums and physical extents grows with file contents. Metadata and space-map capacity, complete metaslabs and available contiguous space constrain writes. Individual file changes use a direct block pointer or up to three levels of indirect blocks. Checksummed data are validated as they are read. Check sync and unmount return codes because consecutive aligned appends may be buffered up to 2 MiB.

## 4. Integrity, mutation, allocation and recovery

Each commit persists replacement data and the inactive generation of dnodes, space maps, dataset and MOS before publishing four independently sealed uberblock copies. A partial publication is repaired only after validating the selected dataset, metadata, four label configurations and prior slots. Tests cover six flush boundaries under each relocation policy and both sector sizes, plus process interruption through the independent package consumer. The OpenZFS zdb test walks the blocks and extracts the populated file for byte comparison. This does not qualify torn-sector recovery, arbitrary foreign pool updates, multi-device layouts, modern feature flags, encryption, snapshots, simultaneous ownership or physical BOOT.

## 5. Build, installation and release

The target installation is `/System/Libraries/Filesystems/ZFS.so` and `/System/Resources/Manuals/Filesystems/ZFS.pdf`. The project release policy is a portable amd64 DEB and a CPU-native source-first RUN, with GitHub's automatic source archive; do not treat this policy statement as verification of the current installer payload. The release workflow is the authoritative executable build and package specification. Historical adapters and test artifacts are not additional production filesystem authorities.

## 6. Qualification and limitations

[Recorded qualification workflow](https://github.com/Infiltrator-Projects/Filesystem-ZFS/actions/runs/45526919027) · [Current workflows](https://github.com/Infiltrator-Projects/Filesystem-ZFS/actions?query=branch%3Amain). A successful workflow establishes the tested scope only, not complete original-format parity, physical-media crash safety, or production BOOT/kernel integration. Use disposable images for destructive qualification.

## 7. Technical references and provenance

- [Provider implementation](module/zfs_module.c)
- [Native design or source provenance](native/filesystems/zfs/DESIGN.md)
- [Migration and source history](MIGRATION_STATUS.md)
- [Earlier compact edition drawing source](docs/ZFS.pdfstreams) and [PDF](docs/ZFS.pdf)
- [Project philosophy](docs/PHILOSOPHY.md)
- [Common ABI](https://github.com/Infiltrator-Projects/Libraries)

The original-format reference and historical migration notes describe different evidence from the current production provider. When descriptions disagree, the current exported descriptor, implementation, executable tests and exact-revision release evidence take precedence.

The [engineering reference](docs/ZFS-TECHNICAL-REFERENCE.md) adds field-level original-format guidance. The PDF and editable reference contain one integrated manual.
