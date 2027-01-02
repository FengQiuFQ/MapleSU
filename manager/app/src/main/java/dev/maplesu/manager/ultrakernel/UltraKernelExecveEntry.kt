package dev.maplesu.manager.ultrakernel

/** Select the legacy exec entry when do_execveat_common is absent (4.18..5.8 __do_execve_file, 4.4 do_execve_common). */
internal object UltraKernelExecveEntry {
    private class MappedExecveSymbols(
        private val delegate: UltraKernelSymbols,
        private val entry: Int,
        val filenameInX0: Boolean,
    ) : UltraKernelSymbols by delegate {
        override fun offsetOf(name: String): Int? =
            if (name == "do_execveat_common") entry else delegate.offsetOf(name)

        override fun offsetsOf(name: String): List<Int> =
            if (name == "do_execveat_common") listOf(entry) else delegate.offsetsOf(name)
    }

    fun filenameInX0(symbols: UltraKernelSymbols): Boolean =
        (symbols as? MappedExecveSymbols)?.filenameInX0 == true

    fun resolve(symbols: UltraKernelSymbols, kernel: ByteArray): UltraKernelSymbols {
        if (symbols.offsetOf("do_execveat_common") != null) return symbols
        val fileEntry = symbols.offsetsOf("__do_execve_file").singleOrNull()
        if (fileEntry != null) {
            val execve = intArrayOf(
                UltraKernelA64.movReg(5, 2), UltraKernelA64.movReg(3, 1), UltraKernelA64.movReg(1, 0),
                UltraKernelA64.movn(0, 99, sf = 0), UltraKernelA64.movReg(2, 31),
                UltraKernelA64.movReg(4, 31), UltraKernelA64.movReg(6, 31, sf = 0), UltraKernelA64.movReg(7, 31),
            )
            val execveat = intArrayOf(
                UltraKernelA64.movReg(6, 4, sf = 0), UltraKernelA64.movReg(5, 3), UltraKernelA64.movReg(3, 2),
                UltraKernelA64.movReg(2, 31), UltraKernelA64.movReg(4, 31), UltraKernelA64.movReg(7, 31),
            )
            val strictMatched = wrapper(symbols, kernel, "do_execve", execve, fileEntry) &&
                wrapper(symbols, kernel, "do_execveat", execveat, fileEntry)
            val callsEntry = strictMatched ||
                callsDirect(symbols, kernel, "do_execve", fileEntry) ||
                callsDirect(symbols, kernel, "do_execveat", fileEntry)
            if (callsEntry) return MappedExecveSymbols(symbols, fileEntry, filenameInX0 = false)
        }
        // Early 4.4 fallback: do_execve_common(struct filename *filename, ...) passes filename in X0.
        if (KernelSeries.isPre510(UltraKernelSpec.releaseOf(kernel))) {
            val commonEntry = symbols.offsetsOf("do_execve_common").singleOrNull()
            if (commonEntry != null) {
                return MappedExecveSymbols(symbols, commonEntry, filenameInX0 = true)
            }
        }
        return symbols
    }

    private fun callsDirect(symbols: UltraKernelSymbols, kernel: ByteArray, caller: String, target: Int): Boolean {
        val start = symbols.offsetsOf(caller).singleOrNull() ?: return false
        val limit = (symbols.nextOffset(start) ?: kernel.size).coerceAtMost(minOf(kernel.size, start + 256))
        if (start < 0 || start + 4 > limit) return false
        var at = start
        while (at + 4 <= limit) {
            val word = UltraKernelA64.le32Bits(kernel, at)
            if (UltraKernelA64.isBl(word)) {
                val dst = at.toLong() + UltraKernelA64.signExtend((word and 0x03FFFFFF).toLong(), 26) * 4
                if (dst == target.toLong()) return true
            }
            at += 4
        }
        return false
    }

    private fun wrapper(
        symbols: UltraKernelSymbols,
        kernel: ByteArray,
        name: String,
        arguments: IntArray,
        entry: Int,
    ): Boolean {
        val start = symbols.offsetsOf(name).singleOrNull() ?: return false
        // Exact SCS/frame save and restore bound the argument moves: no intervening
        // calls, branches or stack arguments can silently change the proved ABI.
        val prefix = intArrayOf(0xF800865E.toInt(), 0xA9BF7BFD.toInt(), 0x910003FD.toInt())
        val suffix = intArrayOf(0xA8C17BFD.toInt(), 0xF85F8E5E.toInt(), UltraKernelA64.RET)
        val end = start.toLong() + (prefix.size + arguments.size + 1 + suffix.size) * 4
        if (start < 0 || end > kernel.size || end > (symbols.nextOffset(start) ?: kernel.size)) return false
        val call = start + (prefix.size + arguments.size) * 4
        val branch = UltraKernelA64.le32Bits(kernel, call)
        if (!UltraKernelA64.isBl(branch) ||
            call.toLong() + UltraKernelA64.signExtend((branch and 0x03FFFFFF).toLong(), 26) * 4 != entry.toLong()
        ) return false
        return (prefix + arguments).withIndex().all { (index, word) ->
            UltraKernelA64.le32Bits(kernel, start + index * 4) == word
        } && suffix.withIndex().all { (index, word) ->
            UltraKernelA64.le32Bits(kernel, call + 4 + index * 4) == word
        }
    }
}
