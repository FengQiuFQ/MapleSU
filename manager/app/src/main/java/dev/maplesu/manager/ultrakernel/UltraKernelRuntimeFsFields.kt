package dev.maplesu.manager.ultrakernel

import dev.maplesu.manager.ultrakernel.UltraKernelLegacyRuntimeFields.Image
import dev.maplesu.manager.ultrakernel.UltraKernelLegacyRuntimeFields.Op
import kotlinx.serialization.json.*

/** Input-Image code shapes and actual operand values, without nominal BTF claims. */
internal object UltraKernelRuntimeFsFields {
    // Complete bodies bind each capture to its data flow, local branch graph and real callees.
    // Annotated operands and page relocations vary; no target field offset is supplied here.
    private val model = Json.parseToJsonElement("""{
  "rules": {
    "file.f_path": [
      16,
      "path-pair-consumed-from-alloc-file-argument",
      [
        [
          "alloc_file",
          56,
          "p8",
          0
        ],
        [
          "do_open_execat",
          164,
          "s9",
          0
        ]
      ]
    ],
    "file.f_inode": [
      8,
      "inode-pointer-from-path-dentry",
      [
        [
          "alloc_file",
          68,
          "u8",
          0
        ],
        [
          "do_open_execat",
          140,
          "u8",
          0
        ]
      ]
    ],
    "file.f_op": [
      8,
      "operations-pointer-from-alloc-file-argument",
      [
        [
          "alloc_file",
          180,
          "u8",
          0
        ],
        [
          "__vfs_write",
          44,
          "u8",
          0
        ]
      ]
    ],
    "file.f_count": [
      8,
      "atomic-long64-increment-if-nonzero",
      [
        [
          "__alloc_file",
          136,
          "u8",
          0
        ],
        [
          "fget_raw",
          92,
          "s9",
          0
        ]
      ]
    ],
    "file.f_flags": [
      4,
      "open-flags32-preserved-from-allocator-argument",
      [
        [
          "__alloc_file",
          188,
          "p4",
          0
        ],
        [
          "do_open_execat",
          284,
          "u4",
          0
        ]
      ]
    ],
    "file.f_mode": [
      4,
      "open-mode32-derived-and-nonseekable-bit-clear",
      [
        [
          "__alloc_file",
          188,
          "p4",
          4
        ],
        [
          "nonseekable_open",
          0,
          "u4",
          0
        ],
        [
          "nonseekable_open",
          12,
          "u4",
          0
        ],
        [
          "vfs_setpos",
          28,
          "u4",
          0
        ]
      ]
    ],
    "file.f_pos": [
      8,
      "signed-position64-compared-written-and-returned",
      [
        [
          "vfs_setpos",
          36,
          "u8",
          0
        ],
        [
          "vfs_setpos",
          48,
          "u8",
          0
        ]
      ]
    ],
    "file.f_cred": [
      8,
      "retained-credential-pointer-with-error-path-release",
      [
        [
          "__alloc_file",
          100,
          "u8",
          0
        ],
        [
          "__alloc_file",
          228,
          "u8",
          0
        ]
      ]
    ],
    "file.private_data": [
      8,
      "opaque-pointer-copied-from-inode-private-data",
      [
        [
          "simple_open",
          8,
          "u8",
          0
        ]
      ]
    ],
    "inode.i_mode": [
      2,
      "inode-mode16-reported-in-generic-fillattr",
      [
        [
          "generic_fillattr",
          20,
          "u2",
          0
        ],
        [
          "do_open_execat",
          144,
          "u2",
          0
        ]
      ]
    ],
    "inode.i_uid": [
      4,
      "inode-uid32-reported-in-generic-fillattr",
      [
        [
          "generic_fillattr",
          36,
          "u4",
          0
        ]
      ]
    ],
    "inode.i_gid": [
      4,
      "inode-gid32-reported-in-generic-fillattr",
      [
        [
          "generic_fillattr",
          44,
          "u4",
          0
        ]
      ]
    ],
    "inode.i_sb": [
      8,
      "superblock-pointer-stored-at-inode-initialization",
      [
        [
          "generic_fillattr",
          0,
          "u8",
          0
        ],
        [
          "inode_init_always",
          16,
          "u8",
          0
        ],
        [
          "exportfs_encode_inode_fh",
          16,
          "u8",
          0
        ]
      ]
    ],
    "inode.i_nlink": [
      4,
      "link-count32-reported-and-initialized-to-one",
      [
        [
          "generic_fillattr",
          28,
          "u4",
          0
        ],
        [
          "inode_init_always",
          72,
          "u4",
          0
        ]
      ]
    ],
    "inode.i_size": [
      8,
      "inode-size64-reported-and-initialized-to-zero",
      [
        [
          "generic_fillattr",
          60,
          "u8",
          0
        ],
        [
          "inode_init_always",
          112,
          "u8",
          0
        ]
      ]
    ],
    "inode.i_generation": [
      4,
      "generation32-serialized-in-child-and-parent-filehandles",
      [
        [
          "exportfs_encode_inode_fh",
          124,
          "u4",
          0
        ],
        [
          "exportfs_encode_inode_fh",
          148,
          "u4",
          0
        ],
        [
          "inode_init_always",
          128,
          "u4",
          0
        ]
      ]
    ],
    "inode.i_writecount": [
      4,
      "atomic-signed32-deny-writers-and-decrement-with-cas",
      [
        [
          "do_open_execat",
          188,
          "u4",
          0
        ],
        [
          "do_open_execat",
          192,
          "add",
          0
        ],
        [
          "inode_init_always",
          108,
          "u4",
          0
        ]
      ]
    ],
    "dentry.d_inode": [
      8,
      "inode-pointer-forwarded-to-generic-fillattr",
      [
        [
          "simple_getattr",
          24,
          "u8",
          0
        ],
        [
          "alloc_file",
          64,
          "u8",
          0
        ],
        [
          "alloc_file",
          76,
          "u8",
          0
        ],
        [
          "alloc_file",
          192,
          "u8",
          0
        ]
      ]
    ],
    "dentry.d_parent": [
      8,
      "rcu-parent-pointer-retained-and-rechecked",
      [
        [
          "dget_parent",
          28,
          "u8",
          0
        ],
        [
          "dget_parent",
          52,
          "u8",
          0
        ],
        [
          "dget_parent",
          116,
          "u8",
          0
        ],
        [
          "dget_parent",
          132,
          "u8",
          0
        ]
      ]
    ],
    "dentry.d_name": [
      16,
      "locked-qstr-pair-snapshot",
      [
        [
          "take_dentry_name_snapshot",
          40,
          "s9",
          0
        ]
      ]
    ],
    "qstr.len": [
      4,
      "name-byte-count32-plus-nul-for-memcpy",
      [
        [
          "take_dentry_name_snapshot",
          68,
          "u4",
          0
        ]
      ]
    ],
    "qstr.name": [
      8,
      "name-pointer64-copied-referenced-or-replaced",
      [
        [
          "take_dentry_name_snapshot",
          44,
          "u8",
          0
        ],
        [
          "take_dentry_name_snapshot",
          52,
          "u8",
          0
        ]
      ]
    ],
    "super_block.s_magic": [
      8,
      "filesystem-magic64-reported-as-statfs-type",
      [
        [
          "simple_statfs",
          16,
          "u8",
          0
        ]
      ]
    ],
    "files_struct.file_lock": [
      4,
      "qspinlock32-acquire-release8",
      [
        [
          "__alloc_fd",
          32,
          "add",
          0
        ],
        [
          "__close_fd",
          20,
          "add",
          0
        ]
      ]
    ],
    "files_struct.fdt": [
      8,
      "descriptor-table-pointer-under-files-lock",
      [
        [
          "__alloc_fd",
          60,
          "u8",
          0
        ],
        [
          "__close_fd",
          40,
          "u8",
          0
        ],
        [
          "__close_fd",
          76,
          "u8",
          0
        ],
        [
          "fget_raw",
          36,
          "u8",
          0
        ],
        [
          "fget_raw",
          160,
          "u8",
          0
        ]
      ]
    ],
    "files_struct.next_fd": [
      4,
      "next-descriptor32-read-updated-and-lowered-on-close",
      [
        [
          "__alloc_fd",
          64,
          "u4",
          0
        ],
        [
          "__alloc_fd",
          176,
          "u4",
          0
        ],
        [
          "__alloc_fd",
          192,
          "u4",
          0
        ],
        [
          "__close_fd",
          164,
          "u4",
          0
        ],
        [
          "__close_fd",
          176,
          "u4",
          0
        ]
      ]
    ],
    "fdtable.max_fds": [
      4,
      "descriptor-limit32-allocation-and-bounds-check",
      [
        [
          "alloc_fdtable",
          144,
          "u4",
          0
        ],
        [
          "__alloc_fd",
          68,
          "u4",
          0
        ],
        [
          "__close_fd",
          44,
          "u4",
          0
        ],
        [
          "fget_raw",
          40,
          "u4",
          0
        ],
        [
          "fget_raw",
          168,
          "u4",
          0
        ]
      ]
    ],
    "fdtable.fd": [
      8,
      "file-pointer-array-allocated-installed-read-and-cleared",
      [
        [
          "alloc_fdtable",
          196,
          "u8",
          0
        ],
        [
          "alloc_fdtable",
          244,
          "u8",
          0
        ],
        [
          "__alloc_fd",
          360,
          "u8",
          0
        ],
        [
          "__alloc_fd",
          436,
          "u8",
          0
        ],
        [
          "__close_fd",
          56,
          "u8",
          0
        ],
        [
          "fget_raw",
          72,
          "u8",
          0
        ]
      ]
    ],
    "fdtable.close_on_exec": [
      8,
      "descriptor-cloexec-bitmap-controlled-by-open-cloexec-bit",
      [
        [
          "alloc_fdtable",
          232,
          "p8",
          0
        ],
        [
          "__alloc_fd",
          300,
          "u8",
          0
        ]
      ]
    ],
    "fdtable.open_fds": [
      8,
      "descriptor-open-bitmap-searched-set-and-cleared",
      [
        [
          "alloc_fdtable",
          232,
          "p8",
          8
        ],
        [
          "__alloc_fd",
          124,
          "u8",
          0
        ],
        [
          "__alloc_fd",
          196,
          "u8",
          0
        ],
        [
          "__alloc_fd",
          248,
          "u8",
          0
        ],
        [
          "__close_fd",
          92,
          "u8",
          0
        ]
      ]
    ],
    "fdtable.full_fds_bits": [
      8,
      "full-descriptor-word-bitmap-searched-set-and-cleared",
      [
        [
          "alloc_fdtable",
          236,
          "u8",
          0
        ],
        [
          "__alloc_fd",
          92,
          "u8",
          0
        ],
        [
          "__alloc_fd",
          268,
          "u8",
          0
        ],
        [
          "__close_fd",
          132,
          "u8",
          0
        ]
      ]
    ],
    "vm_area_struct.vm_file": [
      8,
      "retained-mapping-file-released-before-vma-free",
      [
        [
          "remove_vma_list",
          284,
          "u8",
          0
        ]
      ]
    ],
    "vm_area_struct.vm_end": [
      8,
      "exclusive-vma-end64-bound-in-rbtree-search",
      [
        [
          "find_vma",
          92,
          "s9",
          0
        ]
      ],
      [
        "add",
        [
          "find_vma",
          104,
          "sub",
          0
        ]
      ]
    ],
    "file_operations.write": [
      8,
      "file-write-callback-used-with-file-buffer-count-position",
      [
        [
          "__vfs_write",
          48,
          "u8",
          0
        ]
      ]
    ],
    "mount.mnt_parent": [
      8,
      "parent-mount-pointer-matched-against-vfsmount",
      [
        [
          "__lookup_mnt",
          64,
          "u8",
          0
        ],
        [
          "mnt_set_mountpoint",
          124,
          "p8",
          0
        ],
        [
          "is_path_reachable",
          32,
          "u8",
          0
        ],
        [
          "copy_tree",
          304,
          "u8",
          0
        ],
        [
          "copy_tree",
          320,
          "u8",
          0
        ]
      ]
    ],
    "mount.mnt_mountpoint": [
      8,
      "mountpoint-dentry-referenced-and-compared-in-mount-hash",
      [
        [
          "__lookup_mnt",
          80,
          "u8",
          0
        ],
        [
          "mnt_set_mountpoint",
          124,
          "p8",
          8
        ],
        [
          "copy_tree",
          132,
          "u8",
          0
        ],
        [
          "copy_tree",
          136,
          "u8",
          0
        ],
        [
          "is_path_reachable",
          56,
          "u8",
          0
        ]
      ]
    ],
    "mount.mnt_id": [
      4,
      "mount-id32-returned-from-ida-and-freed-on-error",
      [
        [
          "alloc_vfsmnt",
          80,
          "u4",
          0
        ],
        [
          "alloc_vfsmnt",
          332,
          "u4",
          0
        ],
        [
          "clone_mnt",
          216,
          "u4",
          0
        ]
      ]
    ],
    "mount.mnt_ns": [
      8,
      "mount-namespace-pointer-published-and-read-during-tree-commit",
      [
        [
          "commit_tree",
          64,
          "u8",
          0
        ],
        [
          "copy_mnt_ns",
          572,
          "u8",
          0
        ]
      ]
    ],
    "mount.mnt_mounts": [
      16,
      "child-mount-list-head-initialized-and-traversed",
      [
        [
          "alloc_vfsmnt",
          228,
          "add",
          0
        ],
        [
          "alloc_vfsmnt",
          232,
          "u8",
          0
        ],
        [
          "alloc_vfsmnt",
          236,
          "u8",
          -8
        ],
        [
          "umount_tree",
          180,
          "s9",
          0
        ],
        [
          "umount_tree",
          208,
          "add",
          0
        ],
        [
          "copy_tree",
          144,
          "s9",
          0
        ]
      ]
    ],
    "mount.mnt_child": [
      16,
      "sibling-mount-list-node-used-for-container-conversion",
      [
        [
          "alloc_vfsmnt",
          208,
          "add",
          0
        ],
        [
          "alloc_vfsmnt",
          220,
          "u8",
          0
        ],
        [
          "alloc_vfsmnt",
          224,
          "u8",
          -8
        ],
        [
          "umount_tree",
          92,
          "sub",
          0
        ],
        [
          "umount_tree",
          200,
          "u8",
          0
        ],
        [
          "copy_tree",
          220,
          "sub",
          0
        ]
      ]
    ],
    "vfsmount.mnt_root": [
      8,
      "root-dentry-pointer-retained-when-cloning-mount",
      [
        [
          "clone_mnt",
          368,
          "p8",
          8
        ],
        [
          "copy_tree",
          260,
          "u8",
          0
        ],
        [
          "copy_tree",
          336,
          "u8",
          0
        ]
      ],
      [
        "subtract",
        [
          "__lookup_mnt",
          68,
          "add",
          0
        ]
      ]
    ]
  },
  "recipes": {
    "alloc_file": "f800865e a9be7bfd a9014ff4 910003fd 2a0103e8 d5384109 f9440121 aa0003f4 2a0803e0 aa0203f3 >alloc_empty_file b140041f 540005c8 a9402289 a9002009/ffc07fff f9400688 f9400108/ffc003ff f9000008/ffc003ff f9400688 f9400108/ffc003ff f9401908 f9007c08 b9409109 b9404408 530d312a 0a8a7d29 b9010009 360000e8 f9400a69 b5000069 f9401269 b4000069 320f0108 b9004408 360800e8 f9400e69 b5000069 f9401669 b4000069 320e0108 b9004408 320d0109 12000508 7100051f b9004409 f9000013/ffc003ff 54000181 f9400688 f9400108/ffc003ff 9105d108 14000007 14000001 14000005 14000001 52800029 b829011f 14000002 14000005 a9414ff4 a8c27bfd f85f8e5e d65f03c0 f9800111 885f7d09 11000529 880a7d09 35ffffaa 17fffff7",
    "__alloc_file": "f800865e a9bd7bfd a90157f6 a9024ff4 910003fd 90000016/9f00001f f94052c8 aa0103f5 2a0003f4 5281b801 aa0803e0 >kmem_cache_alloc b4000540 aa0003f3 b4000155 b9009abf 14000007 14000001 14000005 14000001 52800028 b82802bf 14000002 14000036 aa1303e0 f9000275/ffc003ff >security_file_alloc 350003a0 90000001/9f00001f 90000002/9f00001f 52800028 91012260 91260821 91242042 f9000268/ffc003ff f9003e7f b900327f >__mutex_init 1100068a 1206028b 91036268 9103a269 3300054b f9006e68 f9007268 f9007669 f9007a69 29002e74/ffc07fff aa1303e0 a9424ff4 a94157f6 a8c37bfd f85f8e5e d65f03c0 92800173 17fffff9 2a0003f5 f9400260/ffc003ff b40001c0 14000009 14000001 14000007 14000001 52800028 4b0803e8 b8e80009 0b090108 14000003 52800029 1400000e 35000048 >__put_cred f94052c0 aa1303e1 >kmem_cache_free 93407eb3 17ffffe4 f98002b1 885f7ea8 11000508 88097ea8 35ffffa9 17ffffc6 f9800011 885f7c08 4b090108 880afc08 35ffffaa d5033bbf 17ffffed",
    "fget_raw": "f800865e a9bd7bfd f9000bf5 a9024ff4 910003fd d5384108 f9442515 2a0003f3 >__rcu_read_lock f94002a8/ffc003ff b940010a/ffc003ff 6b13015f 54000449 2a1303e9 2a0a03ea eb0a013f da1f03ea d503229f f9400108/ffc003ff 0a13014a f86a5914 b4000354 aa1403e8 f8400d01/ffe00fff b4000201 91000422 14000009 14000001 14000007 14000001 aa0803e0 aa0103ea c8eafd02 aa0a03e0 14000002 14000013 eb01001f aa0003e1 54000120 17fffff1 f94002a8/ffc003ff aa1f03f4 b940010a/ffc003ff 6b13015f 54fffc48 14000002 aa1f03f4 >__rcu_read_unlock aa1403e0 a9424ff4 f9400bf5 a8c37bfd f85f8e5e d65f03c0 f9800111 c85f7d00 ca01000a b500008a c80afd02 35ffff8a d5033bbf 17ffffe7",
    "nonseekable_open": "b9400028/ffc003ff 2a1f03e0 121b7108 b9000028/ffc003ff d65f03c0",
    "simple_open": "f9414808 b4000048 f9000028/ffc003ff 2a1f03e0 d65f03c0",
    "vfs_setpos": "eb02003f b7f80081 540000ed 928002a8 1400000c 928002a8 5400014c b9400009/ffc003ff 36680109 f9400008/ffc003ff eb01011f 54000060 f9000001/ffc003ff f900601f aa0103e0 d65f03c0 aa0803e0 d65f03c0",
    "generic_fillattr": "f9400008/ffc003ff b9401108 b9002828 f9402008 f9001028 79400008/ffc003ff 79000828 b9400008/ffc003ff b9000828 b9400008/ffc003ff b9003028 b9400008/ffc003ff b9003428 b9404c08 b9002c28 f9400008/ffc003ff f9001c28 a945a009 a9042029 a946a009 a9052029 a947a009 a9062029 39423808 52800029 1ac82128 b9000c28 f9404808 f9004028 d65f03c0",
    "inode_init_always": "f800865e a9be7bfd a9014ff4 910003fd f9000020/ffc003ff 39405008 52800029 b9000c3f aa0103f3 39023828 90000008/9f00001f 910c0108 f900b03f b9016829 f9001028 90000008/9f00001f 91100108 f900bc28 b9000029/ffc003ff 7900043f f9405c08 aa0103e0 f800403f f100011f 1a9f07e8 531d7108 79000428 b900003f/ffc003ff f900003f/ffc003ff 39023c3f f900483f 7901183f b900003f/ffc003ff f901343f b9004c3f f9006c3f f900883f >security_inode_alloc 34000060 12800160 14000030 90000001/9f00001f 90000002/9f00001f 91028260 910dbc21 9105e042 91062274 b9008a7f >__init_rwsem 90000008/9f00001f 91088108 b9016e7f f9010668 52819948 72a00208 92800009 a9184e7f f9010a7f b9021a7f b9001e9f b901a268 f9001a74 f9011a7f f901027f f9014a7f f900a67f a9012669 b902767f d5384108 b9401909 9000000a/9f00001f 9107814a 11000529 b9001909 d538d089 8b0a0129 5280002a c85f7d2c 8b0a018c c80b7d2c 35ffffab f9400d09 f1000529 b9001909 54000100 f9400d08 b40000c8 2a1f03e0 a9414ff4 a8c27bfd f85f8e5e d65f03c0 >preempt_schedule_notrace 17fffffa",
    "exportfs_encode_inode_fh": "d10103ff f800865e a9037bfd 9100c3fd f9400008/ffc003ff f9402508 b4000168 f9400108 b4000128 90000009/9f00001f 910a8129 cb090109 93c90929 f100113f 54000442 d63f0100 1400001c b9400048 b40000a3 71000d1f 5400006c 52800088 14000004 7100051f 540000ac 52800048 b9000048 52801fe0 14000010 f9402008 b9000028 b9400008/ffc003ff b9000428 b4000103 f9402068 52800040 b9000828 b9400068/ffc003ff b9000c28 52800088 14000003 52800020 52800048 b9000048 a9437bfd f85f8e5e 910103ff d65f03c0 a93f03a1 d2931700 f2b7dcc0 f2dd8180 f2e363c0 aa0803e1 a9010be8 f90007e3 >__cfi_slowpath a940a3e3 a97f03a1 f9400fe2 17ffffd3",
    "do_open_execat": "d10143ff f800865e a9027bfd a90357f6 a9044ff4 910083fd 90000009/9f00001f 90000008/9f00001f 91324129 f9429d08 a940312b b9401129 1282200a 6a0a005f f81f83a8 a90033eb b90013e9 54000060 928002b3 1400004e aa0103f4 37400082 52880028 376000a2 14000005 52880008 b90013ff 36600042 b90013e8 910003e2 aa1403e1 >do_filp_open aa0003f3 b140041f 540007e8 f9400268/ffc003ff 79400109/ffc003ff 12140d29 7140213f 540006c1 aa1303f5 f8400ea9/ffe00fff 3940412a 3710064a f9400529 39416129 370805e9 b9400109/ffc003ff 91000108/ffc003ff 7100013f 5400076c 5100052a 2a0903e1 1400000a 14000001 14000008 14000001 aa0803e0 2a0a03e2 2a0103ea 88eafd02 2a0a03e0 14000002 14000031 6b09001f 2a0003e9 54fffde1 f9400288 39400108 34000388 a941d261 b940026b/ffc003ff 5280040a 52800409 79400288 72a8000a aa1503e0 12140d08 7140111f 1a890156 53057d68 33140116 2a1603e2 >__fsnotify_parent 350001a0 52800023 aa1403e0 2a1603e1 aa1503e2 aa1f03e4 2a1f03e5 >fsnotify 14000005 92800194 aa1303e0 >fput aa1403f3 90000009/9f00001f f85f83a8 f9429d29 eb08013f 54000141 a9427bfd aa1303e0 a9444ff4 a94357f6 f85f8e5e 910143ff d65f03c0 92800334 17fffff0 >__stack_chk_fail f9800111 885f7d00 4a01000b 3500008b 880bfd0a 35ffff8b d5033bbf 17ffffc9",
    "simple_getattr": "f800865e a9be7bfd a9014ff4 910003fd f9400408 aa0103f4 f9400113/ffc003ff aa1303e0 >generic_fillattr f9401a68 2a1f03e0 f9403508 d37df108 f9004288 a9414ff4 a8c27bfd f85f8e5e d65f03c0",
    "dget_parent": "f800865e a9bd7bfd f9000bf5 a9024ff4 910003fd aa0003f4 >__rcu_read_lock f9400293/ffc003ff 91016260 >lockref_get_not_zero 2a0003f5 >__rcu_read_unlock 34000215 f9400288/ffc003ff eb08027f 540000e1 aa1303e0 a9424ff4 f9400bf5 a8c37bfd f85f8e5e d65f03c0 aa1303e0 >dput 14000004 aa1503e0 >_raw_spin_unlock >__rcu_read_unlock >__rcu_read_lock f9400293/ffc003ff 91016275 aa1503e0 >_raw_spin_lock f9400288/ffc003ff eb08027f 54fffec1 >__rcu_read_unlock b94006a8 340000c8 11000508 aa1503e0 b90006a8 >_raw_spin_unlock 17ffffe5 d4210000",
    "take_dentry_name_snapshot": "f800865e a9bd7bfd f9000bf5 a9024ff4 910003fd 91016033 aa0003f4 aa1303e0 aa0103f5 >_raw_spin_lock f8400ea8/ffe00fff f94002a9/ffc003ff a9002688 f94002a1/ffc003ff 910062a8 eb08003f 540001c1 b94002a8/ffc003ff 91004295 aa1503e0 11000502 >memcpy f9000695 aa1303e0 >_raw_spin_unlock a9424ff4 f9400bf5 a8c37bfd f85f8e5e d65f03c0 d1004028 14000007 14000001 14000005 14000001 52800029 b829011f 17fffff2 14000002 17fffff0 f9800111 885f7d09 11000529 880a7d09 35ffffaa 17fffffa",
    "simple_statfs": "f9403408 52820009 52801fea 2a1f03e0 f9400108/ffc003ff f900202a a9002428 d65f03c0",
    "alloc_super": "f800865e a9bc7bfd f9000bf7 a90257f6 a9034ff4 910003fd 90000008/9f00001f b94f1908 2a0103f5 aa0003f6 35001468 90000008/9f00001f f9469900 5281b801 72a00201 52800002/ffe0001f >kmem_cache_alloc_trace aa0003f3 b4001280 90000017/9f00001f 9101c274 90000001/9f00001f 90000002/9f00001f 9103c268 910b62f7 91271421 91246042 aa1403e0 f9007a68 f9007e68 f9029677 >__init_rwsem aa1403e0 >down_write aa1303e0 >security_sb_alloc 35000da0 910142d6 90000001/9f00001f 910a6260 912d8421 aa1603e2 >__percpu_init_rwsem 35000cc0 90000001/9f00001f 910c6260 91110021 aa1603e2 >__percpu_init_rwsem 35000c00 90000001/9f00001f 910e6260 911bd821 aa1603e2 >__percpu_init_rwsem 35000b40 90000001/9f00001f 90000002/9f00001f 910a0260 91109021 91246042 >__init_waitqueue_head f9429668 90000009/9f00001f 910c6129 f9008669 93407ea9 eb17011f f9002a69 54000080 f9402e68 b27e0108 f9002e68 90000001/9f00001f 90000002/9f00001f 9116e260 91346c21 91246042 a911fe7f f900767f >__mutex_init 90000001/9f00001f 90000002/9f00001f 91182268 91188269 5280002a 91120260 91097c21 91246042 f9030668 f9030a68 b906027f f9031269 f9031669 b9061a7f b900aa6a b900ae6a >__mutex_init 90000001/9f00001f 90000002/9f00001f 9104e260 9132d021 91246042 >__init_rwsem 12b00008 f9001268 52994008 72a77348 b9042268 92f00008 f9021a68 d2800048 f2c00068 f9026e68 90000008/9f00001f 90000009/9f00001f 9110f108 91290129 f9026668 90000008/9f00001f f9001a69 d2f00009 91130275 9110a108 f9021669 12800009 f9026268 52808008 aa1503e0 b904ba69 f9026a68 >prealloc_shrinker 350001a0 9114c260 52800021 aa1f03e2 aa1503e3 >__list_lru_init 350000e0 91154260 52800021 aa1f03e2 aa1503e3 >__list_lru_init 340002c0 aa1403e0 >up_write 9114c260 >list_lru_destroy 91154260 >list_lru_destroy aa1303e0 >security_sb_free f9425660 >kfree 91130260 >free_prealloced_shrinker 910a6260 >percpu_free_rwsem 910c6260 >percpu_free_rwsem 910e6260 >percpu_free_rwsem aa1303e0 >kfree aa1f03f3 aa1303e0 a9434ff4 a94257f6 f9400bf7 a8c47bfd f85f8e5e d65f03c0 90000008/9f00001f f9474900 b5ffebc0 17ffff5b",
    "__alloc_fd": "f800865e a9ba7bfd f9000bfb a90267fa a9035ff8 a90457f6 a9054ff4 910003fd 91000013/ffc003ff aa0003f6 aa1303e0 2a0303f5 2a0203f8 2a0103f7 >_raw_spin_lock f94002da/ffc003ff b94002c8/ffc003ff b9400359/ffc003ff 6b17011f 1a97811b 2a1b03f4 6b19037f 540001e2 f9400340/ffc003ff d346ff21 53067f62 >find_next_zero_bit 531a6408 6b19011f 2a1903f4 540000e8 f9400340/ffc003ff 6b1b011f 1a9b8102 aa1903e1 >find_next_zero_bit aa0003f4 6b18029f 540005a2 aa1603e0 2a1403e1 >expand_files 37f80560 35fffc80 b94002c8/ffc003ff 6b17011f 54000063 11000688 b90002c8/ffc003ff f940034a/ffc003ff 1100fe88 7100029f 1a94b109 13067d28 937d7d0c f86c694d 121a652b 4b0b0288 5280002b 9ac82168 aa0801ab f82c694b f940034b/ffc003ff 53067e8a f86a596b b100057f 54000121 f940034b/ffc003ff 530c7e8c d37df18c 5280002e f86c696d 9aca21ca aa0a01aa f82c696a f940034a/ffc003ff 93467d29 37980155 f869794b 9ad4256c 3600014c 8a280168 14000007 128002f4 14000009 2a0003f4 14000007 f869794b aa080168 f8297948 f9400348/ffc003ff f8745908 b5000188 aa1303e0 >_raw_spin_unlock 2a1403e0 a9454ff4 a94457f6 a9435ff8 a94267fa f9400bfb a8c67bfd f85f8e5e d65f03c0 90000000/9f00001f 91384000 2a1403e1 2a1403f5 >printk f9400348/ffc003ff f835791f 17ffffee",
    "__close_fd": "f800865e a9bd7bfd a90157f6 a9024ff4 910003fd 91000014/ffc003ff aa0003f3 aa1403e0 2a0103f5 >_raw_spin_lock f9400268/ffc003ff b9400109/ffc003ff 6b15013f 540004c9 f9400108/ffc003ff f8755916 b4000476 2a1503e9 f829791f f9400268/ffc003ff 1100fea9 710002bf 1a95b129 f940010a/ffc003ff 13067d2b 937d7d6b 121a6529 f86b694c 4b0902a9 5280002d 9ac921a9 8a290189 f82b6949 f9400108/ffc003ff 530c7ea9 d37df129 53067eab f869690a 9acb21ab 8a2b014a f829690a b9400268/ffc003ff 6b15011f 54000049 b9000275/ffc003ff aa1403e0 >_raw_spin_unlock aa1603e0 aa1303e1 >filp_close 14000004 aa1403e0 >_raw_spin_unlock 12800100 a9424ff4 a94157f6 a8c37bfd f85f8e5e d65f03c0",
    "alloc_fdtable": "f800865e a9bd7bfd f9000bf5 a9024ff4 910003fd 53077c08 7100011f dac01108 52800029 cb0803e8 9ac82128 90000009/9f00001f b9410929 5280100a 53196108 1a880148 9000000a/9f00001f b94f194a 6b08013f 51000529 32001529 1a892514 3500064a 90000008/9f00001f f9468900 52819801 72a00801 52800002/ffe0001f >kmem_cache_alloc_trace aa0003f3 b4000480 2a1403f5 52819801 d37df2a0 72a00801 12800002 b9000274/ffc003ff >kvmalloc_node b4000320 d346fea9 1100fd29 53027e88 53037d29 121c6108 927d5129 8b080128 f101011f 52800809 52819801 f9000260/ffc003ff 9a898100 72a00801 12800002 >kvmalloc_node b40000e0 53037e88 8b080009 8b080128 a9000269/ffc07fff f9000268/ffc003ff 14000006 f9400260/ffc003ff >kvfree aa1303e0 >kfree aa1f03f3 aa1303e0 a9424ff4 f9400bf5 a8c37bfd f85f8e5e d65f03c0 90000008/9f00001f f9473900 b5fff9e0 17ffffcc",
    "vm_area_alloc": "f800865e a9be7bfd a9014ff4 910003fd 90000008/9f00001f f9416908 aa0003f4 52819801 aa0803e0 >kmem_cache_alloc aa0003f3 b40001e0 52800002/ffe0001f aa1303e0 2a1f03e1 >memset 90000008/9f00001f 913bc108 9101e269 5280002a f9002274 f9004a68 f9003e69 f9004269 b900ba7f b900be6a aa1303e0 a9414ff4 a8c27bfd f85f8e5e d65f03c0",
    "__vfs_write": "d102c3ff f800865e a9097bfd a90a4ff4 910243fd 90000008/9f00001f f9429d08 aa0303f3 aa0203e4 aa0003f4 f81f83a8 f9400009/ffc003ff f9400128/ffc003ff b40002a8 90000009/9f00001f 912ca129 cb090109 93c90929 f103d93f 54000ba2 aa1403e0 aa0403e2 aa1303e3 d63f0100 90000009/9f00001f f85f83a8 f9429d29 eb08013f 54000a61 a9497bfd a94a4ff4 f85f8e5e 9102c3ff d65f03c0 f9401528 b40004c8 a93e93a1 a906ffff a905ffff a904ffff a903ffff a902ffff f90013ff b9404289 53097d28 530e7d2a 121f0108 121e014a 2a080148 37600109 f9407e8a f940014a f940154b 3941416b 3720006b 3940314a 3600004a 321c0108 b940368a 530f7d29 121b0129 3500006a f940128a 39423d4a d538410b f944a16b 2a090108 7140415f 52a00029 1a893149 b40000ab 7940296a 14000004 928002a0 17ffffce 2a1f03ea a904fff4 a905ffff b9006be8 7900dbe9 7900dfea b90073ff b4000073 f9400268 14000002 aa1f03e8 910083e0 d10063a2 52800021 52800023 f9002be8 >iov_iter_init f9401688 f9401514 90000008/9f00001f 91035108 cb080288 93c80908 f100b11f 54000302 910123e0 910083e1 d63f0280 b108441f 54000340 b4fff5f3 f100041f 54fff5ab f9402be8 f9000268 17ffffaa >__stack_chk_fail d29a7e20 f2b96080 f2da1240 f2e3afc0 a90107e4 aa0803e1 f90007e8 >__cfi_slowpath a94093e8 f9400fe1 17ffff9a d28e58c0 f2aeb160 f2c093a0 f2f32360 aa1403e1 >__cfi_slowpath 17ffffe3 d4210000",
    "umount_tree": "d10203ff f800865e a9027bfd a9036ffc a90467fa a9055ff8 a90657f6 a9074ff4 910083fd 90000008/9f00001f f9429d08 2a0103f3 aa0003f4 910023e9 f81f83a8 a900a7e9 36080061 aa1403e0 >propagate_mount_unlock b40004b4 910023f7 aa1403f8 14000003 f1000118/ffc003ff 54000400 b9403308 9102c315 aa1503e0 32050108 b9003308 >__list_del_entry_valid 36000080 a94b2309 f9000528 f9000109 f94007f6 910023e1 aa1503e0 aa1603e2 >__list_add_valid 36000080 f90006d5 a90b5f16 f90007f5 aa1803e9 f8400d28/ffe00fff eb09011f 54fffd01 eb14031f 540000e0 f9400308/ffc003ff f9400b18 91000309/ffc003ff eb09011f 54ffff40 17ffffe0 f94007f5 910023f6 14000004 f81d82b4 f81e02b4 f94002b5 eb1502df 54000120 d100a2b4 aa1403e0 >__list_del_entry_valid 3607ff00 a97da2a9 f9000528 f9000109 17fffff4 36080073 910023e0 >propagate_umount f94007f4 910023fa eb14035f 54001540 90000015/9f00001f 9000001c/9f00001f 9106a2b5 d538411b 14000009 52a00081 aa1603e0 >change_mnt_propagation aa1a03fc 910023fa f94007f4 eb14035f 540013a0 91004296 aa1603e0 >__list_del_entry_valid 36000080 a9412289 f9000528 f9000109 aa1403e0 f9000a96 f9000e96 >__list_del_entry_valid 36000080 a9402289 f9000528 f9000109 f9000294 f9402e88 d102c296 f9000694 b40001e8 b9407109 f940350a 51000529 b9007109 90000009/9f00001f f940d129 eb09015f 540000e0 91014100 52800021 52800022 aa1f03e3 f9003509 >__wake_up f9002e9f 370001b3 f8560288 eb16011f 54000b60 b9403109 7205013f 1a9f17f7 371001b3 36d80189 38582289 7219013f 1a9f17f7 14000008 b8580289 f8560288 32070129 eb16011f b8180289 54000980 52800037 b9401b69 1280000b 11000529 b9001b69 f9403908 d538d089 8b080128 885f7d0a 0b0b014a 88097d0a 35ffffa9 f9400f68 f1000508 b9001b68 540008e0 f9400f68 b40008a8 360008d7 f8570288 d100a297 aa1703e0 a9362296 >__list_del_entry_valid 36000080 a97da289 f9000528 f9000109 f81d8297 f8558288 f81e0297 b40000c8 f94002c9 f9000109 b4000049 f9000528 f815829f f9403a88 b40000c8 f9403689 f9000109 b4000049 f9000528 a906fe9f f9403297 f900329f b94022e8 71000508 b90022e8 54000341 f9400af8 f9400ee8 b5000828 91016319 aa1903e0 >_raw_spin_lock b9400308 aa1903e0 120f7908 b9000308 >_raw_spin_unlock 90000001/9f00001f aa1803e0 913d2021 >dput_to_list a94026e8 f9000128 b4000048 f9000509 d2802009 f2fbd5a9 91008928 aa1703e0 a90022e9 >kfree 52a00081 aa1603e0 >change_mnt_propagation f940d789 aa1403e8 f8068d09 b4000049 f9000528 f90002a8 f9003a95 17ffff72 >preempt_schedule_notrace 3707f797 aa1c03fa f856029c d100a298 aa1803e0 f9404397 9101e399 aa1903e2 aa1703e1 >__list_add_valid 3607ec20 f9004398 a93dde99 f90002f8 17ffff5d 90000009/9f00001f f85f83a8 f9429d29 eb08013f 54000141 a9427bfd a9474ff4 a94657f6 a9455ff8 a94467fa a9436ffc f85f8e5e 910203ff d65f03c0 >__stack_chk_fail d4210000",
    "copy_mnt_ns": "b4002221 d101c3ff f800865e a9027bfd a90367fa a9045ff8 a90557f6 a9064ff4 910083fd aa0103f7 37880240 14000007 14000001 14000005 14000001 52800028 b82802ff 14000002 14000100 a9427bfd aa1703e0 a9464ff4 a94557f6 a9445ff8 a94367fa f85f8e5e 9101c3ff d65f03c0 f94012f6 aa0203e0 2a1f03e1 aa0303f4 aa0203f8 >alloc_mnt_ns aa0003f3 b140041f 54000069 aa1303f7 17ffffed 90000000/9f00001f 913c4000 >down_write f9401ee8 f94012c1 528004a9 aa1603e0 eb18011f 528000a8 1a890102 >copy_tree aa0003f5 b13ffc1f 54000223 >namespace_unlock f9402668 b40000e8 b9401a68 52a20009 90000000/9f00001f 912e4000 0b090101 >ida_free f9402260 528000a1 >dec_ucount aa1303e0 >kfree aa1503f7 17ffffcf f9401ee8 eb18011f 54000660 90000017/9f00001f 911602f7 910012e0 >_raw_spin_lock b94002e8 11000508 b90002e8 d5033abf b4000495 52a00888 52a00089 aa1503ea 14000003 f102216a 540003c0 aa0a03ec f84c0d8b b857018d 530c2dae 120b01d1 721a01bf 530f39af 120c01ce 2a0d022d 120d01ef 2a0e01ad 1a880130 2a0f01ad 2a1001ad 320901ae eb0b019f 1a8d01cb b817018b f85b8d8b eb0c017f 54fffd41 eb15015f 540000e0 f940454b f940094a 9101e14c eb0c017f 54ffff40 17ffffe2 d5033abf b94002e8 11000508 b80046e8 aa1703e0 >_raw_spin_unlock f9001275 f9405eb7 9100a278 9102c2b9 aa1803e0 aa1703e1 aa1903e2 >__list_add_valid 36000080 f9005eb8 a902de79 f90002f8 b40010b6 aa1f03f9 aa1f03f8 d5384117 5280003a aa1503e8 aa1603e9 14000002 b4000e29 f9000113/ffc003ff b940726a 1100054a b900726a b4000614 f9400e8b 9100012a/ffc003ff eb0b015f 540002a1 b1008118 54000220 b9401aeb 1100056b b9001aeb f9402b0b d538d08c 8b0b018b 885f7d6d 0b1a01ad 880c7d6d 35ffffac f9400eeb f100056b b9001aeb 54000980 f9400eeb b400094b f9000e98 aa0a03f8 f940168b eb0b015f 540002a1 b1008119 54000220 b9401aeb 1100056b b9001aeb f9402b2b d538d08c 8b0b018b 885f7d6d 0b1a01ad 880c7d6d 35ffffac f9400eeb f100056b b9001aeb 54000760 f9400eeb b400072b f9001699 aa0a03f9 aa0903eb f8478d6a eb0b015f 54000101 eb16013f 54000520 f940452a f9400929 9101e12b eb0b015f 54ffff40 d1022149 aa0803eb f8478d6a eb0b015f 54000101 eb15011f 54000560 f940450a f9400908 9101e10b eb0b015f 54ffff40 f1022148 54000480 f940112b f940110a 14000003 d1022169 f940112b eb0a017f 54fff580 aa0903ec f8478d8b eb0c017f 54ffff21 eb16013f 540000e0 f940452b f9400929 9101e12c eb0c017f 54ffff40 17fffff1 aa1f03e9 17fffff0 aa1f03e9 17ffffdd f81f83a8 a900abe9 >preempt_schedule_notrace a940abe9 f85f83a8 17ffffb2 f81f83a8 a900abe9 >preempt_schedule_notrace a940abe9 f85f83a8 17ffffc3 >namespace_unlock b40000b8 b9412f08 d1008300 35000148 >mntput_no_expire b4ffe419 b9412f28 d1008320 350000e8 >mntput_no_expire 17ffff1b >namespace_unlock 17ffff19 b9014c1f 17fffff6 b9014c1f 17fffff9 d4210000 f98002f1 885f7ee8 11000508 88097ee8 35ffffa9 17fffefc",
    "find_vma": "f800865e a9bd7bfd f9000bf5 a9024ff4 910003fd aa0103f3 aa0003f5 >vmacache_find aa0003f4 b40000e0 aa1403e0 a9424ff4 f9400bf5 a8c37bfd f85f8e5e d65f03c0 f94006a8 b40002a8 aa1f03f4 14000004 91002108 f9400108 b4000168 f8400109/ffe00fff eb13013f 54ffff69 d1000114/ffc003ff f9400289 eb13013f 54000089 91004108 f9400108 b5fffee8 b4fffd34 aa1303e0 aa1403e1 >vmacache_update 17ffffe5 aa1f03f4 17ffffe3",
    "alloc_vfsmnt": "f800865e a9bd7bfd f9000bf5 a9024ff4 910003fd 90000015/9f00001f f9408ea8 aa0003f4 5281b801 aa0803e0 >kmem_cache_alloc aa0003f3 b40009e0 90000000/9f00001f 913d6000 12800002 52819803 2a1f03e1 >ida_alloc_range 37f80880 b9000260/ffc003ff b40000d4 52819801 aa1403e0 >kstrdup_const f9005660 b4000720 52800100 52800081 52819803 2a1f03e2 >pcpu_alloc.llvm.6129115856031034312 f9003a60 b4000600 d5384108 b9401909 11000529 b9001909 f9403a69 d538d08a 8b090149 5280002a 885f7d2c 0b0a018c 880b7d2c 35ffffab f9400d09 f1000529 b9001909 54000600 f9400d08 b40005c8 91000268/ffc003ff f9002e7f a9007e7f f9000268/ffc003ff f9000268/ffc003ff 91000268/ffc003ff f9000268/ffc003ff f9000268/ffc003ff 9102c268 f9005a68 f9005e68 91030268 f9006268 f9006668 91034268 f9006a68 f9006e68 91038268 f9007268 f9007668 9103c268 f9007a68 f9007e68 9104a268 a911fe7f f9009668 f9009a68 f900ae7f 1400000b f9405660 >kfree_const b9400261/ffc003ff 90000000/9f00001f 913d6000 >ida_free f9408ea0 aa1303e1 >kmem_cache_free aa1f03f3 aa1303e0 a9424ff4 f9400bf5 a8c37bfd f85f8e5e d65f03c0 >preempt_schedule_notrace 17ffffd2",
    "is_path_reachable": "f800865e a9bf7bfd 910003fd f9400048 91000009/ffc003ff eb08013f 54000120 aa0003e9 f9400000/ffc003ff eb09001f 54000140 9100000a/ffc003ff eb08015f 54ffff41 f9400121/ffc003ff f9400448 aa0103e0 aa0803e1 >is_subdir 14000002 2a1f03e0 12000000 a8c17bfd f85f8e5e d65f03c0",
    "remove_vma_list": "d101c3ff f800865e a9017bfd a9026ffc a90367fa a9045ff8 a90557f6 a9064ff4 910043fd a94c2009 aa0003f3 aa0103f4 eb08013f 54000042 f9006268 aa1f03f5 9103c276 91038269 9103a278 528020d9 5280003a f90007e9 a940268a f9402a97 cb0a0129 d34cfd3c 8a1902ea cb1c0108 f100115f f9006668 aa1803e8 54000100 aa1603e8 374000d7 52802148 8a0802e8 f100091f f94007e8 54000081 f9400109 cb1c0129 f9000109 f9404a88 f9400a9b b4000168 f9400508 b4000128 90000009/9f00001f 91324129 cb090109 93c90929 f1006d3f 540003e2 aa1403e0 d63f0100 d35552e8 9102f289 1400000b 14000001 14000009 14000001 5280002a 4b0a03ea b8ea012b 0b0b014a 8a88ff97 3500018a 14000004 14000027 8a88ff97 3500010a f9400280/ffc003ff b4000040 >fput 90000008/9f00001f f9416900 aa1403e1 >kmem_cache_free 8b1502f5 b40001bb f9406668 aa1b03f4 17ffffc4 d291b7c0 f2b89de0 f2d029e0 f2ed29e0 aa0803e1 f90003e8 >__cfi_slowpath f94003e8 17ffffda 90000008/9f00001f b948b902 90000000/9f00001f cb1503e1 91390000 >percpu_counter_add_batch a9417bfd a9464ff4 a94557f6 a9445ff8 a94367fa a9426ffc f85f8e5e 9101c3ff d65f03c0 f9800131 885f7d2a 4b1a014a 880bfd2a 35ffffab d5033bbf 17ffffd4",
    "mnt_init": "d100c3ff f800865e a9017bfd f90013f3 910043fd 90000000/9f00001f 52840003 913aec00 52800001/ffe0001f 72a00083 2a1f03e2 2a1f03e4 2a1f03e5 aa1f03e6 >kmem_cache_create_usercopy 90000008/9f00001f f941ed02 90000008/9f00001f f9008d00 90000000/9f00001f 90000005/9f00001f 90000006/9f00001f 91141800 910480a5 910490c6 52800101 52800263 52800084 aa1f03e7 f90003ff >alloc_large_system_hash 90000008/9f00001f f941f102 90000013/9f00001f f9009660 90000000/9f00001f 90000005/9f00001f 90000006/9f00001f 91164800 9104c0a5 9104d0c6 52800101 52800263 52800084 aa1f03e7 f90003ff >alloc_large_system_hash 90000008/9f00001f f9009d00 b4000400 f9409668 b40003c8 >kernfs_init >sysfs_init 340000e0 2a0003e2 90000000/9f00001f 90000001/9f00001f 9136a400 9134dc21 >printk 90000000/9f00001f 91183400 aa1f03e1 >kobject_create_and_add 90000008/9f00001f f900cd00 b50000c0 90000000/9f00001f 90000001/9f00001f 9105c000 9134dc21 >printk >shmem_init >init_rootfs >init_mount_tree a9417bfd f94013f3 f85f8e5e 9100c3ff d65f03c0 90000000/9f00001f 911c7400 >panic",
    "mnt_set_mountpoint": "f800865e a9bd7bfd f9000bf5 a9024ff4 910003fd b9402029 d5384108 aa0203f3 aa0103f4 11000529 b9002029 b9401909 aa0003f5 11000529 b9001909 f9403809 d538d08a 8b090149 5280002a 885f7d2c 0b0a018c 880b7d2c 35ffffab f9400d09 f1000529 b9001909 54000240 f9400d08 b4000208 f9400a88 f9008a74 a9002275/ffc07fff f8418e89 91046268 f9008e69 b4000049 f9000528 f9000288 f9009274 a9424ff4 f9400bf5 a8c37bfd f85f8e5e d65f03c0 >preempt_schedule_notrace 17fffff0",
    "commit_tree": "d10183ff f800865e a9027bfd a9035ff8 a90457f6 a9054ff4 910083fd 90000008/9f00001f f9429d08 f81f83a8 f9400818 910023e8 a900a3e8 eb00031f 54000b40 f9405c14 f9400317/ffc003ff 9102c015 aa0003f3 910023e0 aa1403e1 aa1503e2 910023f6 >__list_add_valid 36000080 f9005e76 a900d3f5 f9000296 f94007e8 eb0802df 540000c0 910023e9 f9002d17 f9400108 eb08013f 54ffffa1 f9401ae8 f94007e9 910023ea eb09015f 540000e0 f940010a f9400beb f9000528 f9000109 f900016a f900054b 294e22e9 9100830a 9000000b/9f00001f 0b080128 290e7ee8 f9400e68 90000009/9f00001f b9412129 f940956b d346fd08 8b4a1908 9000000a/9f00001f b941254a 9ac92509 0b080128 8a0a0108 8b080d69 f9400128 a9002668 c89ffd33 b4000048 f9000513 f9404314 91022275 9101e316 aa1503e0 aa1403e1 aa1603e2 >__list_add_valid 36000080 f9004315 a908d276 f9000295 b4000177 90000008/9f00001f f940d109 910142e0 52800021 52800022 91000529 aa1f03e3 f900d109 f90036e9 >__wake_up 90000009/9f00001f f85f83a8 f9429d29 eb08013f 54000101 a9427bfd a9454ff4 a94457f6 a9435ff8 f85f8e5e 910183ff d65f03c0 >__stack_chk_fail d4210000",
    "copy_tree": "d10203ff f800865e a9027bfd a9036ffc a90467fa a9055ff8 a90657f6 a9074ff4 910083fd 2a0203f3 aa0103f6 aa0003f9 37100062 3940c728 37281a48 37300173 f94032c8 90000009/9f00001f 91210129 eb09011f 540000c1 f9403ec8 90000009/9f00001f 911e0129 eb09011f 540018e0 aa1903e0 aa1603e1 2a1303e2 >clone_mnt aa0003fb b140041f 540017c8 f9400328/ffc003ff f9000368/ffc003ff aa1903e8 f8400d15/ffe00fff eb15011f f90007e8 540016e0 9000001a/9f00001f 9102c368 9116035a aa1b03fc f81f83a8 d5384117 f90003f6 14000006 a940d7e8 f94003f6 f94002b5 eb15011f 54001540 f85902a0 aa1603e1 d10002b4/ffc003ff >is_subdir f9000bf5 b4fffed4 3607fea0 aa1403f8 37100073 b9403308 37680f48 37300193 f9400308/ffc003ff 9000000a/9f00001f 9121014a f9403109 eb0a013f 540000c1 f9403d08 90000009/9f00001f 911e0129 eb09011f 540010e0 f9400308/ffc003ff aa1c03f6 eb08033f 540000a0 f9400339/ffc003ff f9400ad6 eb08033f 54ffffa1 f9400301/ffc003ff aa1803e0 2a1303e2 >clone_mnt aa0003fc b140041f 54001128 91001340 >_raw_spin_lock b9400348 11000508 b9000348 d5033abf f9405f79 f85f83a2 9102c39a aa1a03e0 aa1903e1 >__list_add_valid 360000a0 f85f83a8 f9005f7a a90b6788 f900033a f9408b19 5280002b b9402328 11000508 b9002328 b9401ae8 11000508 b9001ae8 f9403ac8 d538d089 8b080128 885f7d0a 0b0b014a 88097d0a 35ffffa9 f9400ee8 f1000508 b9001ae8 54000bc0 f9400ee8 b4000b88 f9400b28 f9008b99 aa1703f5 2a1303f7 a9012396 f8418f29 91046388 f9008f89 b4000049 f9000528 f9000328 f9400f88 f9009399 9000000a/9f00001f b941214a 910002c9/ffc003ff 9000000b/9f00001f d346fd08 b941256b 8b491908 90000009/9f00001f f9409529 9aca250a 0b080148 8a0b0108 8b080d29 f9400128 aa1b03f3 a9002788 c89ffd3c b4000048 f900051c f94042d9 9102239a 9101e2db aa1a03e0 aa1903e1 aa1b03e2 >__list_add_valid 36000080 f90042da a908e79b f900033a 9000001a/9f00001f d5033abf 9116035a b9400348 aa1a03e0 11000508 b8004408 >_raw_spin_unlock aa1803f9 aa1303fb 2a1703f3 aa1503f7 1400000c 37b80528 f9404308 9101e309 eb09011f 540000e0 aa0803e9 f85f8108 d100412a eb0a011f 54ffff81 d1022138 aa1803e9 f8478d28 eb09011f 54000101 eb14031f 54ffece0 f9404708 f9400b18 9101e309 eb09011f 54ffff40 f1022118 54ffeda1 17ffff5f f9404308 9101e309 eb09011f 54fffde0 aa0803e9 f85f8108 d100412a eb0a011f 54ffff81 17ffffe8 >preempt_schedule_notrace 17ffffa4 aa1b03fc 14000015 928002bc 14000013 9280001c b400023b 91001353 aa1303e0 >_raw_spin_lock b9400348 52800021 aa1b03e0 11000508 b9000348 d5033abf >umount_tree d5033abf b9400348 aa1303e0 11000508 b9000348 >_raw_spin_unlock a9427bfd aa1c03e0 a9474ff4 a94657f6 a9455ff8 a94467fa a9436ffc f85f8e5e 910203ff d65f03c0",
    "__lookup_mnt": "90000009/9f00001f b9412129 9000000b/9f00001f d346fc28 9000000a/9f00001f b941256b 8b401908 f940954a 9ac92509 0b080128 8a0b0108 f8687948 b5000088 1400000a f9400108 b4000108 f9400109/ffc003ff 91000129/ffc003ff eb00013f 54ffff61 f9400109/ffc003ff eb01013f 54ffff01 aa0803e0 d65f03c0",
    "clone_mnt": "f800865e a9ba7bfd f9000bfb a90267fa a9035ff8 a90457f6 a9054ff4 910003fd aa0003f4 f940141b f9405400 2a0203f5 aa0103f6 >alloc_vfsmnt b4000400 f9401b68 aa0003f3 f9403d17 b4000177 90000008/9f00001f 913ac108 cb0802e8 93c80908 f100151f 540015e2 f9402e80 d63f02e0 f9002e60 b4000320 52800648 6a0802bf 54000220 2a1f03fa b9014a7f 361804d5 90000000/9f00001f 913c0000 52800021 12800002 52819803 91052278 >ida_alloc_range 2a0003f7 37f80160 b9000317 1400001a 92800173 1400008f b9414a88 b9014a68 37180295 2a1f03fa 14000014 12800177 b9400261/ffc003ff 90000000/9f00001f 913d6000 >ida_free f9402e60 >kfree f9405660 >kfree_const f9403a60 >free_percpu 90000008/9f00001f f9408d00 aa1303e1 >kmem_cache_free 93407ef3 14000079 34fffba8 5280003a b9403288 5297bfe9 72bf7fe9 0a090108 b9003268 9102b368 14000009 14000001 14000007 14000001 52800029 b829011f f900167b b50000b6 14000006 14000077 f900167b b4000076 910162c0 >lockref_get a9005a76/ffc07fff 90000016/9f00001f 911602d6 910012c0 f9000a73 >_raw_spin_lock b94002c8 91026278 9103c379 aa1803e0 11000508 b90002c8 d5033abf f9407f77 aa1903e2 aa1703e1 >__list_add_valid 36000080 f9007f78 a909de79 f90002f8 d5033abf b94002c8 11000508 b80046c8 aa1603e0 >_raw_spin_unlock 37080495 36280075 3940c688 37200428 372005d5 3700007a 3940c688 36200188 aa1403f6 f84d0ed8 91034277 aa1703e0 aa1603e1 aa1803e2 >__list_add_valid 36000080 f9000717 a90d5a78 f90002d7 f9408288 b4000188 aa1403f6 f84f0ed8 9103c277 aa1703e0 aa1603e1 aa1803e2 >__list_add_valid 36000080 f9000717 a90f5a78 f90002d7 f9408288 f9008268 3500029a 14000017 aa1403f6 f84e0ed8 9103c277 aa1703e0 aa1603e1 aa1803e2 >__list_add_valid 36000080 f9000717 a90f5a78 f90002d7 b9403268 f9008274 14000002 b9403268 12137908 b9003268 340000ba b9403268 12127508 32140108 b9003268 360001b5 f84c0e95 eb15029f 54000140 91030276 aa1603e0 aa1403e1 aa1503e2 >__list_add_valid 36000080 f90006b6 a90c5275 f9000296 aa1303e0 a9454ff4 a94457f6 a9435ff8 a94267fa f9400bfb a8c67bfd f85f8e5e d65f03c0 d29ea800 f2ad07e0 f2cc55c0 f2f19660 aa1703e1 >__cfi_slowpath 17ffff4c f9800111 885f7d09 11000529 880a7d09 35ffffaa 17ffff85"
  },
  "addresses": {
    "mount.mnt": [
      "embedded-vfsmount-address-projection",
      [
        [
          "__lookup_mnt",
          68,
          "add",
          0
        ],
        [
          "is_path_reachable",
          16,
          "add",
          0
        ],
        [
          "is_path_reachable",
          44,
          "add",
          0
        ],
        [
          "copy_tree",
          576,
          "add",
          0
        ],
        [
          "copy_mnt_ns",
          596,
          "add",
          0
        ]
      ]
    ]
  }
}
""").jsonObject
    private val rules = model.getValue("rules").jsonObject
    private val recipes = model.getValue("recipes").jsonObject
    val supported: Set<String> = rules.keys
    private val addresses = model.getValue("addresses").jsonObject
    val supportedAddresses: Set<String> = addresses.keys

    private fun need(ok: Boolean, code: String) = UltraKernelLegacyRuntimeFields.need(ok, code)
    private fun signed(value: Long, bits: Int): Long =
        if (value and (1L shl (bits - 1)) != 0L) value - (1L shl bits) else value
    private fun address(at: Int, word: Long): Int {
        val immediate = (((word ushr 5) and 0x7ffffL) shl 2) or ((word ushr 29) and 3L)
        return if (word and 0x9f000000L == 0x90000000L)
            (at and -4096) + (signed(immediate, 21) shl 12).toInt()
        else at + signed(immediate, 21).toInt()
    }
    private fun calls(view: Image, rows: List<Op>, name: String) = UltraKernelLegacyRuntimeFields.calls(view, rows, name)
    private fun recipe(view: Image, name: String): List<Op> {
        val rows = view.function(name)
        val tokens = recipes.getValue(name).jsonPrimitive.content.split(' ')
        need(rows.size == tokens.size, "FS_RECIPE_EXTENT:$name")
        for ((row, token) in rows.zip(tokens)) {
            val (at, word) = row
            if (token.startsWith('>')) {
                val callee = token.substring(1)
                need(word and 0xfc000000L == 0x94000000L && at in calls(view, listOf(row), callee),
                    "FS_RECIPE_CALLEE:$name:$callee")
            } else {
                val parts = token.split('/')
                val expected = parts[0].toLong(16)
                val mask = if (parts.size == 2) parts[1].toLong(16) else 0xffffffffL
                need(word and mask == expected, "FS_RECIPE_OPCODE:$name:${(at - rows.first().at).toString(16)}")
            }
            view.word(at)
        }
        return rows
    }
    private fun operand(word: Long, kind: String): Int {
        if (kind.startsWith('u')) {
            val scale = kind.substring(1).toInt()
            need(word and 0x3b000000L == 0x39000000L && (1 shl (word ushr 30).toInt()) == scale,
                "FS_UNSIGNED_ACCESS_WIDTH")
            return (((word ushr 10) and 4095L) * scale).toInt()
        }
        if (kind.startsWith('p')) {
            val scale = kind.substring(1).toInt()
            need(word and 0x3a000000L == 0x28000000L && (if (word and (1L shl 31) != 0L) 8 else 4) == scale,
                "FS_PAIRED_ACCESS_WIDTH")
            return (signed((word ushr 15) and 127L, 7) * scale).toInt()
        }
        if (kind == "s9") {
            need(word and 0x3b200000L == 0x38000000L, "FS_UNSCALED_ACCESS")
            return signed((word ushr 12) and 511L, 9).toInt()
        }
        need(kind in setOf("add", "sub") && word and (if (kind == "add") 0xffc00000L else 0xdfc00000L) ==
            (if (kind == "add") 0x91000000L else 0xd1000000L), "FS_FIELD_ADDRESS")
        return ((word ushr 10) and 4095L).toInt()
    }
    private fun cacheInput(view: Image, consumer: String): Int {
        val rows = view.function(consumer)
        val allocated = calls(view, rows, "kmem_cache_alloc").singleOrNull()
            ?: error("LEGACY_IMAGE_LAYOUT:FS_CACHE_ALLOCATOR:$consumer")
        val candidates = mutableListOf<Int>()
        for ((at, word) in rows) {
            if (at >= allocated || word and 0xffc0001fL != 0xf9400000L) continue
            val register = ((word ushr 5) and 31L).toInt()
            val page = rows.lastOrNull { it.at < at && it.word and 0x9f00001fL ==
                (0x90000000L or register.toLong()) } ?: continue
            view.word(at); view.word(page.at)
            view.noClobber(rows, register, page.at, at, "FS_CACHE_DIRECT_PAGE")
            view.noClobber(rows, 0, at, allocated, "FS_CACHE_DIRECT_ARGUMENT")
            candidates += address(page.at, page.word) + (((word ushr 10) and 4095L) * 8).toInt()
        }
        if (candidates.isNotEmpty()) {
            need(candidates.size == 1, "FS_CACHE_DIRECT_UNIQUE")
            return candidates.single()
        }
        val moved = view.one(rows.filter { it.at < allocated }, "NAMESPACE_CACHE_ARGUMENT:$consumer") {
            it and 0xffe0ffffL == 0xaa0003e0L }
        val pointer = ((moved.word ushr 16) and 31L).toInt()
        val load = rows.lastOrNull { it.at < moved.at && it.word and 0xffc0001fL ==
            (0xf9400000L or pointer.toLong()) } ?: error("LEGACY_IMAGE_LAYOUT:NAMESPACE_CACHE_INPUT_LOAD:$consumer")
        val register = ((load.word ushr 5) and 31L).toInt()
        val page = rows.lastOrNull { it.at < load.at && it.word and 0x9f00001fL ==
            (0x90000000L or register.toLong()) } ?: error("LEGACY_IMAGE_LAYOUT:NAMESPACE_CACHE_INPUT_PAGE:$consumer")
        listOf(moved.at, load.at, page.at).forEach { view.word(it) }
        view.noClobber(rows, register, page.at, load.at, "NAMESPACE_CACHE_INPUT_ADDRESS")
        view.noClobber(rows, pointer, load.at, moved.at, "NAMESPACE_CACHE_INPUT_POINTER")
        view.noClobber(rows, 0, moved.at, allocated, "NAMESPACE_CACHE_INPUT_FORWARD")
        return address(page.at, page.word) + (((load.word ushr 10) and 4095L) * 8).toInt()
    }
    private fun slab(view: Image, initializer: String, consumer: String, cacheName: String, publication: Int = 4): Int {
        val expected = cacheInput(view, consumer)
        val rows = view.function(initializer)
        val allocations = (calls(view, rows, "kmem_cache_create") + calls(view, rows, "kmem_cache_create_usercopy"))
            .distinct().sorted()
        val found = mutableListOf<Int>()
        for (allocated in allocations) {
            val page = view.word(allocated + publication); val store = view.word(allocated + publication + 4)
            val register = (page and 31L).toInt()
            if (page and 0x9f000000L != 0x90000000L || register in setOf(0, 31) ||
                store and 0xffc003ffL != (0xf9000000L or (register.toLong() shl 5))) continue
            if (address(allocated + publication, page) + (((store ushr 10) and 4095L) * 8).toInt() != expected) continue
            view.noClobber(rows, 0, allocated, allocated + publication + 4, "FS_CACHE_CREATED_RESULT")
            val start = allocations.filter { it < allocated }.maxOrNull()?.plus(12) ?: rows.first().at
            val prefix = rows.filter { it.at >= start && it.at < allocated }
            val nameAdd = view.one(prefix, "FS_CACHE_NAME_ADD") { it and 0xffc003ffL == 0x91000000L }
            val namePage = view.one(prefix.filter { it.at < nameAdd.at }, "FS_CACHE_NAME_PAGE") {
                it and 0x9f00001fL == 0x90000000L }
            view.noClobber(rows, 0, namePage.at, nameAdd.at, "FS_CACHE_NAME_PAGE_CLOBBER")
            view.noClobber(rows, 0, nameAdd.at, allocated, "FS_CACHE_NAME_CLOBBER")
            val nameAt = address(namePage.at, namePage.word) + ((nameAdd.word ushr 10) and 4095L).toInt()
            val encoded = (cacheName + '\u0000').toByteArray(Charsets.US_ASCII)
            need(nameAt >= 0 && nameAt <= view.kernel.size - encoded.size &&
                view.kernel.copyOfRange(nameAt, nameAt + encoded.size).contentEquals(encoded), "FS_CACHE_NAME:$cacheName")
            val sizeWord = view.one(prefix, "FS_CACHE_SIZE") { it and 0xff80001fL == 0x52800001L }
            val size = (((sizeWord.word ushr 5) and 0xffffL) shl (((sizeWord.word ushr 21) and 3L).toInt() * 16)).toInt()
            view.noClobber(rows, 1, sizeWord.at, allocated, "FS_CACHE_SIZE_CLOBBER")
            need(size > 0, "FS_CACHE_ZERO_SIZE"); found += size
        }
        need(found.size == 1, "FS_CACHE_PUBLICATION:$cacheName")
        return found.single()
    }
    private fun constantBefore(view: Image, rows: List<Op>, register: Int, stop: Int): Pair<Int, Int> {
        var tracked = register
        for ((at, word) in rows.asReversed()) {
            if (at >= stop || (word and 31L).toInt() != tracked) continue
            view.word(at)
            if (word and 0x7fe0ffe0L == 0x2a0003e0L) {
                tracked = ((word ushr 16) and 31L).toInt()
                if (tracked == 31) return 0 to at
                continue
            }
            if (word and 0x7f800000L == 0x52800000L)
                return (((word ushr 5) and 0xffffL) shl (((word ushr 21) and 3L).toInt() * 16)).toInt() to at
            error("LEGACY_IMAGE_LAYOUT:RUNTIME_CONSTANT_VALUE")
        }
        error("LEGACY_IMAGE_LAYOUT:RUNTIME_CONSTANT_MISSING")
    }
    private fun allocation(view: Image, anchor: String): Int {
        val rows = recipe(view, anchor)
        val allocated = calls(view, rows, "kmem_cache_alloc_trace").singleOrNull()
            ?: error("LEGACY_IMAGE_LAYOUT:FS_ALLOCATION_CALL:$anchor")
        val (size, at) = constantBefore(view, rows, 2, allocated)
        view.noClobber(rows, 2, at, allocated, "FS_ALLOCATION_SIZE_CLOBBER")
        need(size > 0, "FS_ALLOCATION_SIZE"); return size
    }
    fun selected(kernel: ByteArray, symbols: UltraKernelSymbols, name: String): JsonObject {
        need(name in supported, "RUNTIME_FIELD_UNSUPPORTED:$name")
        val view = Image(kernel, symbols)
        val rule = rules.getValue(name).jsonArray
        val width = rule[0].jsonPrimitive.int; val semantic = rule[1].jsonPrimitive.content
        val bodies = mutableMapOf<String, List<Op>>()
        var values = rule[2].jsonArray.map { source ->
            val parts = source.jsonArray; val anchor = parts[0].jsonPrimitive.content
            val relative = parts[1].jsonPrimitive.int; val encoding = parts[2].jsonPrimitive.content
            val delta = parts[3].jsonPrimitive.int
            val rows = bodies.getOrPut(anchor) { recipe(view, anchor) }
            need(relative >= 0 && relative % 4 == 0 && relative / 4 < rows.size, "FS_CAPTURE_BOUNDS")
            operand(rows[relative / 4].word, encoding) + delta
        }
        need(values.distinct().size == 1, "FS_FIELD_CONFLICT:$name")
        if (rule.size == 4) {
            val transform = rule[3].jsonArray; val operation = transform[0].jsonPrimitive.content
            need(operation in setOf("add", "subtract"), "FS_FIELD_TRANSFORM")
            val parts = transform[1].jsonArray; val anchor = parts[0].jsonPrimitive.content
            val relative = parts[1].jsonPrimitive.int; val encoding = parts[2].jsonPrimitive.content
            val delta = parts[3].jsonPrimitive.int
            val rows = bodies.getOrPut(anchor) { recipe(view, anchor) }
            need(relative >= 0 && relative % 4 == 0 && relative / 4 < rows.size, "FS_CAPTURE_BOUNDS")
            val adjustment = operand(rows[relative / 4].word, encoding) + delta
            values = values.map { if (operation == "add") it + adjustment else it - adjustment }
        }
        val owner = name.substringBefore('.')
        val size: Int; val extentKind: String
        if (owner in setOf("file", "inode", "dentry")) {
            val anchors = when (owner) {
                "file" -> listOf("files_init", "__alloc_file", "filp")
                "inode" -> listOf("inode_init", "alloc_inode", "inode_cache")
                else -> listOf("vfs_caches_init", "__d_alloc", "dentry")
            }
            size = slab(view, anchors[0], anchors[1], anchors[2]); extentKind = "slab-cache-object"
        } else if (owner == "files_struct") {
            val record = UltraKernelLegacyNamespaceLayouts.derive(kernel, symbols).selected(owner, setOf("count"))
            val extent = record.getValue("physicalExtent").jsonObject
            size = extent.getValue("bytes").jsonPrimitive.int; extentKind = extent.getValue("kind").jsonPrimitive.content
            for (row in record.getValue("decisiveInstructions").jsonArray) {
                val item = row.jsonObject
                view.used[item.getValue("offset").jsonPrimitive.int] = item.getValue("word").jsonPrimitive.long
            }
        } else if (owner == "mount") {
            recipe(view, "mnt_init")
            size = slab(view, "mnt_init", "alloc_vfsmnt", "mnt_cache", publication = 12)
            extentKind = "slab-cache-object"
        } else if (owner == "vm_area_struct") {
            val rows = recipe(view, "vm_area_alloc")
            val clearing = calls(view, rows, "memset").singleOrNull()
                ?: error("LEGACY_IMAGE_LAYOUT:FS_VMA_CLEAR_CALL")
            val (cleared, at) = constantBefore(view, rows, 2, clearing)
            view.noClobber(rows, 2, at, clearing, "FS_VMA_CLEAR_SIZE")
            size = slab(view, "proc_caches_init", "vm_area_alloc", "vm_area_struct")
            extentKind = "slab-cache-object"
            need(cleared == size, "FS_VMA_CLEAR_EXTENT")
        } else if (owner in setOf("file_operations", "vfsmount")) {
            size = values.first() + width
            extentKind = if (owner == "file_operations") "indirect-call-consumed-projection" else
                "referenced-pointer-projection"
        } else if (owner == "qstr") {
            // The qualified snapshot copies exactly one 64-bit pair at its output.
            size = 16; extentKind = "copied-pair-projection"
        } else {
            size = allocation(view, if (owner == "super_block") "alloc_super" else "alloc_fdtable")
            extentKind = "allocator-request"
        }
        if (name == "files_struct.file_lock") {
            UltraKernelLegacyRuntimeFields.qspin(view); need(width == 4, "FS_LOCK_WIDTH")
        }
        val offset = values.singleOrNull() ?: values.first()
        need(offset >= 0 && width > 0 && offset.toLong() + width <= size.toLong(), "RUNTIME_FIELD_EXTENT:$name")
        return buildJsonObject {
            put("schema", "maplesu-image-runtime-field/1"); put("origin", "input-image-machine-code")
            put("kernelSha256", UltraKernelSpec.sha256(kernel)); put("name", name)
            put("offset", offset); put("bytes", width)
            put("ownerExtent", buildJsonObject { put("bytes", size); put("kind", extentKind); put("completeCType", false) })
            put("semanticEncoding", semantic); put("nominalTypeQualified", false)
            put("decisiveInstructions", buildJsonArray { for ((at, word) in view.used) add(buildJsonObject {
                put("offset", at); put("word", word) }) })
        }
    }
    fun selectedAddress(kernel: ByteArray, symbols: UltraKernelSymbols, name: String): JsonObject {
        need(name in supportedAddresses, "RUNTIME_ADDRESS_UNSUPPORTED:$name")
        val view = Image(kernel, symbols)
        val rule = addresses.getValue(name).jsonArray
        val semantic = rule[0].jsonPrimitive.content
        val bodies = mutableMapOf<String, List<Op>>()
        val values = rule[1].jsonArray.map { source ->
            val parts = source.jsonArray; val anchor = parts[0].jsonPrimitive.content
            val relative = parts[1].jsonPrimitive.int; val encoding = parts[2].jsonPrimitive.content
            val delta = parts[3].jsonPrimitive.int
            val rows = bodies.getOrPut(anchor) { recipe(view, anchor) }
            need(relative >= 0 && relative % 4 == 0 && relative / 4 < rows.size, "FS_CAPTURE_BOUNDS")
            operand(rows[relative / 4].word, encoding) + delta
        }
        need(values.distinct().size == 1, "FS_ADDRESS_CONFLICT:$name")
        recipe(view, "mnt_init")
        val size = slab(view, "mnt_init", "alloc_vfsmnt", "mnt_cache", publication = 12)
        val offset = values.first()
        need(offset >= 0 && offset < size, "RUNTIME_ADDRESS_EXTENT:$name")
        return buildJsonObject {
            put("schema", "maplesu-image-runtime-address/1"); put("origin", "input-image-machine-code")
            put("kernelSha256", UltraKernelSpec.sha256(kernel)); put("name", name); put("offset", offset)
            put("ownerExtent", buildJsonObject {
                put("bytes", size); put("kind", "slab-cache-object"); put("completeCType", false)
            })
            put("semanticEncoding", semantic); put("projectionOnly", true); put("nominalTypeQualified", false)
            put("decisiveInstructions", buildJsonArray { for ((at, word) in view.used) add(buildJsonObject {
                put("offset", at); put("word", word) }) })
        }
    }
}