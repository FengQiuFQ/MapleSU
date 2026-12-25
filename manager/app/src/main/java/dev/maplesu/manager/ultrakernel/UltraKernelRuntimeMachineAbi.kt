package dev.maplesu.manager.ultrakernel

import kotlinx.serialization.json.*

/** Qualifies the compiled representation against operations recovered from this Image.
 * Pointer identities and atomic/list/value operations are separate from nominal C types.
 * Address projections never assign a target aggregate width or manufacture a signature. */
internal object UltraKernelRuntimeMachineAbi {
    private data class Rule(val signature: String, val operation: String)
    private val values = mapOf(
        "cred.cap_ambient" to Rule("skernel_cap_struct:8{0=a2:i4:32;}", "credential-ambient-capability64-prctl-clear-all"),
        "cred.cap_bset" to Rule("skernel_cap_struct:8{0=a2:i4:32;}", "credential-bounding-capability-words-prctl-bit-query"),
        "cred.cap_effective" to Rule("skernel_cap_struct:8{0=a2:i4:32;}", "credential-capability64-capget-caller-output"),
        "cred.cap_inheritable" to Rule("skernel_cap_struct:8{0=a2:i4:32;}", "credential-capability64-capget-caller-output"),
        "cred.cap_permitted" to Rule("skernel_cap_struct:8{0=a2:i4:32;}", "credential-capability64-capget-caller-output"),
        "cred.egid" to Rule("s:4{0=i4:32;}", "credential-id32-syscall-overflow-return"),
        "cred.euid" to Rule("s:4{0=i4:32;}", "credential-id32-syscall-overflow-return"),
        "cred.fsgid" to Rule("s:4{0=i4:32;}", "setfsgid-old-value-and-new-credential-write32"),
        "cred.fsuid" to Rule("s:4{0=i4:32;}", "setfsuid-old-value-and-new-credential-write32"),
        "cred.gid" to Rule("s:4{0=i4:32;}", "credential-id32-syscall-overflow-return"),
        "cred.group_info" to Rule("*sgroup_info", "credential-group-info-pointer64-retain-release-publication"),
        "cred.non_rcu" to Rule("i4:16777248", "credential-non-rcu32-clear-on-retain-direct-release-selector"),
        "cred.securebits" to Rule("i4:32", "credential-securebits32-prctl-get-securebits"),
        "cred.security" to Rule("*v", "credential-lsm-blob-pointer64-prepare-free-clear"),
        "cred.sgid" to Rule("s:4{0=i4:32;}", "credential-saved-id32-getres-third-output"),
        "cred.suid" to Rule("s:4{0=i4:32;}", "credential-saved-id32-getres-third-output"),
        "cred.uid" to Rule("s:4{0=i4:32;}", "credential-id32-syscall-overflow-return"),
        "cred.usage" to Rule("s:4{0=i4:16777248;}", "credential-cas-refcount32-release-zero-check"),
        "cred.user" to Rule("*suser_struct", "credential-refcounted-user-pointer64-free-uid"),
        "cred.user_ns" to Rule("*suser_namespace", "credential-user-namespace-pointer64-capable-namespace-argument"),
        "dentry.d_inode" to Rule("*sinode", "inode-pointer-forwarded-to-generic-fillattr"),
        "dentry.d_name" to Rule("sqstr:16{0=u:8{0=s:8{0=i4:32;32=i4:32;};0=i8:64;};64=*i1:8;}", "locked-qstr-pair-snapshot"),
        "dentry.d_parent" to Rule("*sdentry", "rcu-parent-pointer-retained-and-rechecked"),
        "fdtable.close_on_exec" to Rule("*i8:64", "descriptor-cloexec-bitmap-controlled-by-open-cloexec-bit"),
        "fdtable.fd" to Rule("**sfile", "file-pointer-array-allocated-installed-read-and-cleared"),
        "fdtable.full_fds_bits" to Rule("*i8:64", "full-descriptor-word-bitmap-searched-set-and-cleared"),
        "fdtable.max_fds" to Rule("i4:32", "descriptor-limit32-allocation-and-bounds-check"),
        "fdtable.open_fds" to Rule("*i8:64", "descriptor-open-bitmap-searched-set-and-cleared"),
        "file.f_count" to Rule("s:8{0=i8:16777280;}", "atomic-long64-increment-if-nonzero"),
        "file.f_cred" to Rule("*scred", "retained-credential-pointer-with-error-path-release"),
        "file.f_flags" to Rule("i4:32", "open-flags32-preserved-from-allocator-argument"),
        "file.f_inode" to Rule("*sinode", "inode-pointer-from-path-dentry"),
        "file.f_mode" to Rule("i4:32", "open-mode32-derived-and-nonseekable-bit-clear"),
        "file.f_op" to Rule("*sfile_operations", "operations-pointer-from-alloc-file-argument"),
        "file.f_path" to Rule("spath:16{0=*svfsmount;64=*sdentry;}", "path-pair-consumed-from-alloc-file-argument"),
        "file.f_pos" to Rule("i8:16777280", "signed-position64-compared-written-and-returned"),
        "file.private_data" to Rule("*v", "opaque-pointer-copied-from-inode-private-data"),
        "file_operations.write" to Rule("*fi8:16777280(*sfile;*i1:8;i8:64;*i8:16777280;)", "file-write-callback-used-with-file-buffer-count-position"),
        "files_struct.count" to Rule("s:4{0=i4:16777248;}", "atomic-add-sub-32"),
        "files_struct.fdt" to Rule("*sfdtable", "descriptor-table-pointer-under-files-lock"),
        "files_struct.file_lock" to Rule("sspinlock:4{0=u:4{0=sraw_spinlock:4{0=sqspinlock:4{0=u:4{0=s:4{0=i4:16777248;};0=s:2{0=i1:8;8=i1:8;};0=s:4{0=i2:16;16=i2:16;};};};};};}", "qspinlock32-acquire-release8"),
        "files_struct.next_fd" to Rule("i4:32", "next-descriptor32-read-updated-and-lowered-on-close"),
        "fs_struct.lock" to Rule("sspinlock:4{0=u:4{0=sraw_spinlock:4{0=sqspinlock:4{0=u:4{0=s:4{0=i4:16777248;};0=s:2{0=i1:8;8=i1:8;};0=s:4{0=i2:16;16=i2:16;};};};};};}", "qspinlock32-acquire-release8"),
        "fs_struct.pwd" to Rule("spath:16{0=*svfsmount;64=*sdentry;}", "referenced-mount-dentry-pair"),
        "fs_struct.root" to Rule("spath:16{0=*svfsmount;64=*sdentry;}", "referenced-mount-dentry-pair"),
        "fs_struct.seq" to Rule("sseqcount:4{0=i4:32;}", "seqcount32-odd-even-under-spinlock"),
        "inode.i_generation" to Rule("i4:32", "generation32-serialized-in-child-and-parent-filehandles"),
        "inode.i_gid" to Rule("s:4{0=i4:32;}", "inode-gid32-reported-in-generic-fillattr"),
        "inode.i_mode" to Rule("i2:16", "inode-mode16-reported-in-generic-fillattr"),
        "inode.i_nlink" to Rule("i4:32", "link-count32-reported-and-initialized-to-one"),
        "inode.i_sb" to Rule("*ssuper_block", "superblock-pointer-stored-at-inode-initialization"),
        "inode.i_size" to Rule("i8:16777280", "inode-size64-reported-and-initialized-to-zero"),
        "inode.i_uid" to Rule("s:4{0=i4:32;}", "inode-uid32-reported-in-generic-fillattr"),
        "inode.i_writecount" to Rule("s:4{0=i4:16777248;}", "atomic-signed32-deny-writers-and-decrement-with-cas"),
        "mm_struct.mm_count" to Rule("s:4{0=i4:16777248;}", "atomic-mm-count32-retain-release-mmdrop"),
        "mount.mnt_child" to Rule("slist_head:16{0=*slist_head;64=*slist_head;}", "sibling-mount-list-node-used-for-container-conversion"),
        "mount.mnt_id" to Rule("i4:16777248", "mount-id32-returned-from-ida-and-freed-on-error"),
        "mount.mnt_mountpoint" to Rule("*sdentry", "mountpoint-dentry-referenced-and-compared-in-mount-hash"),
        "mount.mnt_mounts" to Rule("slist_head:16{0=*slist_head;64=*slist_head;}", "child-mount-list-head-initialized-and-traversed"),
        "mount.mnt_ns" to Rule("*smnt_namespace", "mount-namespace-pointer-published-and-read-during-tree-commit"),
        "mount.mnt_parent" to Rule("*smount", "parent-mount-pointer-matched-against-vfsmount"),
        "nsproxy.count" to Rule("s:4{0=i4:16777248;}", "atomic-nsproxy-count32-retain-release-free"),
        "nsproxy.mnt_ns" to Rule("*smnt_namespace", "mnt-namespace-pointer64"),
        "qstr.len" to Rule("i4:32", "name-byte-count32-plus-nul-for-memcpy"),
        "qstr.name" to Rule("*i1:8", "name-pointer64-copied-referenced-or-replaced"),
        "seccomp.filter" to Rule("*sseccomp_filter", "seccomp-filter-pointer64-retain-release-free"),
        "seccomp.mode" to Rule("i4:16777248", "prctl-seccomp-mode-signed32"),
        "sighand_struct.siglock" to Rule("sspinlock:4{0=u:4{0=sraw_spinlock:4{0=sqspinlock:4{0=u:4{0=s:4{0=i4:16777248;};0=s:2{0=i1:8;8=i1:8;};0=s:4{0=i2:16;16=i2:16;};};};};};}", "qspinlock32-irqsave-restore"),
        "signal_struct.thread_head" to Rule("slist_head:16{0=*slist_head;64=*slist_head;}", "signal-thread-list-next64-prev64-runtime-sentinel"),
        "super_block.s_magic" to Rule("i8:64", "filesystem-magic64-reported-as-statfs-type"),
        "task_struct.alloc_lock" to Rule("sspinlock:4{0=u:4{0=sraw_spinlock:4{0=sqspinlock:4{0=u:4{0=s:4{0=i4:16777248;};0=s:2{0=i1:8;8=i1:8;};0=s:4{0=i2:16;16=i2:16;};};};};};}", "qspinlock32-acquire-release8"),
        "task_struct.atomic_flags" to Rule("i8:64", "atomic-bitset64-no-new-privs-bit0"),
        "task_struct.comm" to Rule("a16:i1:8", "task-comm-locked-bounded-char-copy-and-terminator"),
        "task_struct.cred" to Rule("*scred", "current-credential-pointer64-id-syscall"),
        "task_struct.files" to Rule("*sfiles_struct", "files-struct-pointer64"),
        "task_struct.flags" to Rule("i4:32", "task-flags32-pf-exiting-read-modify-write"),
        "task_struct.fs" to Rule("*sfs_struct", "fs-struct-pointer64"),
        "task_struct.mm" to Rule("*smm_struct", "locked-retained-mm-pointer64"),
        "task_struct.nsproxy" to Rule("*snsproxy", "nsproxy-pointer64"),
        "task_struct.pid" to Rule("i4:16777248", "task-pid-signed32-registered-sched-fork-parent-child-copy"),
        "task_struct.rcu" to Rule("scallback_head:16{0=*scallback_head;64=*fv(*scallback_head;);}", "rcu-next64-callback64-delayed-task-release"),
        "task_struct.real_cred" to Rule("*scred", "rcu-cas-retained-real-credential-pointer64"),
        "task_struct.real_parent" to Rule("*stask_struct", "rcu-parent-task-pointer64"),
        "task_struct.seccomp" to Rule("sseccomp:16{0=i4:16777248;64=*sseccomp_filter;}", "inline-seccomp-mode-and-refcounted-filter-range"),
        "task_struct.self_exec_id" to Rule("i8:64", "exec-generation64-increment-before-handler-flush"),
        "task_struct.sighand" to Rule("*ssighand_struct", "rcu-rechecked-sighand-pointer64"),
        "task_struct.signal" to Rule("*ssignal_struct", "signal-cache-pointer64-checked-release"),
        "task_struct.stack" to Rule("*v", "referenced-task-stack-pointer64-clear-after-free"),
        "task_struct.thread_node" to Rule("slist_head:16{0=*slist_head;64=*slist_head;}", "thread-list-next64-prev64-initialize-insert-unlink"),
        "task_struct.usage" to Rule("srefcount_struct:4{0=s:4{0=i4:16777248;};}", "checked-task-refcount32"),
        "thread_info.flags" to Rule("i8:64", "thread-flags64-signal-set-clear-entry-return"),
        "thread_info.preempt_count" to Rule("i8:64", "combined-preempt64-low-count32-high-resched32"),
        "vfsmount.mnt_root" to Rule("*sdentry", "root-dentry-pointer-retained-when-cloning-mount"),
        "vm_area_struct.vm_end" to Rule("i8:64", "exclusive-vma-end64-bound-in-rbtree-search"),
        "vm_area_struct.vm_file" to Rule("*sfile", "retained-mapping-file-released-before-vma-free"),
    )
    private val addresses = mapOf(
        "task_struct.thread_info" to Rule("thread_info", "inline-current-task-four-word-machine-prefix"),
        "mm_struct.mmap_lock" to Rule("rw_semaphore", "rwsem-initialized-and-acquired-released-machine-span"),
        "mount.mnt" to Rule("vfsmount", "embedded-vfsmount-address-projection"),
    )

    private fun origin(imageSha256: String, key: String, record: JsonObject, schema: String) {
        require(record["schema"]?.jsonPrimitive?.content == schema &&
            record["origin"]?.jsonPrimitive?.content == "input-image-machine-code" &&
            record["kernelSha256"]?.jsonPrimitive?.content == imageSha256 &&
            record["name"]?.jsonPrimitive?.content == key &&
            record["nominalTypeQualified"]?.jsonPrimitive?.booleanOrNull == false &&
            record["ownerExtent"]?.jsonObject?.get("completeCType")?.jsonPrimitive?.booleanOrNull == false &&
            record["decisiveInstructions"]?.jsonArray?.isNotEmpty() == true) {
            "ULTRA_KERNEL_RUNTIME_MACHINE_ORIGIN:$key"
        }
    }

    fun verifyValue(imageSha256: String, field: UltraKernelManagerClaimPayload.RuntimeLayoutField,
        target: UltraKernelLayoutField, record: JsonObject) {
        origin(imageSha256, field.key, record, "maplesu-image-runtime-field/1")
        val rule = values[field.key] ?: error("ULTRA_KERNEL_RUNTIME_MACHINE_CONSUMER:${field.key}")
        require(field.signature == rule.signature &&
            record["semanticEncoding"]?.jsonPrimitive?.content == rule.operation &&
            record["offset"]?.jsonPrimitive?.intOrNull == target.offsetBytes &&
            record["bytes"]?.jsonPrimitive?.intOrNull == target.widthBytes &&
            record["ownerExtent"]?.jsonObject?.get("bytes")?.jsonPrimitive?.intOrNull == target.ownerSizeBytes) {
            "ULTRA_KERNEL_RUNTIME_MACHINE_REPRESENTATION:${field.key}"
        }
    }

    fun verifyAddress(imageSha256: String, field: UltraKernelManagerClaimPayload.RuntimeLayoutField,
        compiledWidth: Int, record: JsonObject) {
        origin(imageSha256, field.key, record, "maplesu-image-runtime-address/1")
        val rule = addresses[field.key] ?: error("ULTRA_KERNEL_RUNTIME_ADDRESS_CONSUMER:${field.key}")
        val offset = record.getValue("offset").jsonPrimitive.int
        val owner = record.getValue("ownerExtent").jsonObject.getValue("bytes").jsonPrimitive.int
        require(record["projectionOnly"]?.jsonPrimitive?.booleanOrNull == true &&
            setOf("bytes", "aggregateBytes", "nominalSize").none(record::containsKey) &&
            record["semanticEncoding"]?.jsonPrimitive?.content == rule.operation &&
            compiledWidth > 0 && field.signature?.startsWith("s${rule.signature}:$compiledWidth{") == true &&
            field.signature.endsWith("}") && offset >= 0 && offset < owner &&
            field.alignment in 1..4096 && field.alignment and (field.alignment - 1) == 0) {
            "ULTRA_KERNEL_RUNTIME_ADDRESS_PROJECTION:${field.key}"
        }
    }
}
