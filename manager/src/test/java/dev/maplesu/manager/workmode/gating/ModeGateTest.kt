package dev.maplesu.manager.workmode.gating

import dev.maplesu.manager.workmode.WorkMode
import java.lang.reflect.Modifier
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * ModeGate 的主机侧契约（纯 JVM，不触 Android）。
 *
 * 真实的 `ModeGate.log` 依赖 `android.util.Log` / `android.os.Process`，主机 JVM 上没有可断言的
 * 输出；因此这里只锁定它的三个纯输入面：
 * 1. [ModeComponentIds] 的已知 id 表（唯一、格式正确、KSU 禁用表与已声明组件完全一致）；
 * 2. 模式判定矩阵（Ultra/Lite = A/LITE，Normal = B/KSU）与未知值的 fail-closed
 *    （返回 null，**绝不**回退 LITE）；
 * 3. [ModeGateFormat] 对 [ModeGateFormat.Action] × [ModeGateFormat.Reason] 全组合的输出。
 */
class ModeGateTest {

    private val className = Regex("[a-z0-9_.]+\\.[A-Z][A-Za-z0-9]*")

    /**
     * ModeComponentIds 的全部 String 常量（反射，按字段名排序）。
     * 新增常量自动纳入校验，不再靠手抄表；KSU_DISABLED_COMPONENTS 是 List，不在其中。
     */
    private val allIds: List<Pair<String, String>> =
        ModeComponentIds::class.java.declaredFields
            .filter { Modifier.isStatic(it.modifiers) && it.type == String::class.java }
            .map { it.name to (it.get(null) as String) }
            .sortedBy { it.first }

    /** Manifest 里的组件类名（受 ModeComponentSwitcher 管控的那组）；其余常量是门控点 id。 */
    private val componentClassIds: List<Pair<String, String>> =
        allIds.filter { (_, id) -> id.matches(className) }

    @Test
    fun everyKnownComponentIdIsUniqueAndWellFormed() {
        val all = allIds.map { it.second }
        assertTrue("reflection found no String constants in ModeComponentIds", all.isNotEmpty())
        assertEquals("duplicate id in ModeComponentIds", all.size, all.toSet().size)

        for ((name, id) in allIds) {
            assertEquals("$name must not carry padding", id, id.trim())
            assertFalse("$name must be ASCII (no Chinese): $id", id.any { it.code > 0x7e })
            assertFalse("$name must not contain '=': $id", id.contains('='))
            assertFalse("$name must not contain whitespace: $id", id.any { it.isWhitespace() })
        }

        val gateId = Regex("[a-z0-9_]+(\\.[a-z0-9_]+)+")
        val gateIds = allIds - componentClassIds.toSet()
        assertTrue("no gate ids found", gateIds.isNotEmpty())
        for ((name, id) in gateIds) {
            assertTrue("$name must be a dotted lowercase id: $id", id.matches(gateId))
        }
        for ((name, id) in componentClassIds) {
            assertTrue("$name must be a fully qualified class name: $id", id.matches(className))
        }
    }

    @Test
    fun ksuDisabledComponentsExactlyCoverDeclaredComponents() {
        val declared = componentClassIds.map { it.second }.toSet()
        val disabled = ModeComponentIds.KSU_DISABLED_COMPONENTS
        assertTrue("Normal must disable the A-only components", disabled.isNotEmpty())
        assertEquals("duplicate entry", disabled.size, disabled.toSet().size)
        // 双向集合相等：漏掉一个导出的 service 也会失败。
        assertEquals(
            "KSU_DISABLED_COMPONENTS must exactly match declared components",
            declared,
            disabled.toSet(),
        )
    }

    @Test
    fun knownModeWiresResolveForNormalUltraAndLite() {
        // Ultra 的 wire 是 A（历史上叫 Lite）；Normal 的 wire 是 B（KSU）。
        for (wire in listOf("A", "a", " A ", "LITE", "lite", "Lite")) {
            assertEquals("wire=$wire", WorkMode.LITE, WorkMode.fromWire(wire))
        }
        for (wire in listOf("B", "b", " B ", "KSU", "ksu", "Ksu")) {
            assertEquals("wire=$wire", WorkMode.KSU, WorkMode.fromWire(wire))
        }
        assertEquals("A", WorkMode.LITE.suffix)
        assertEquals("B", WorkMode.KSU.suffix)
        assertEquals(WorkMode.LITE, WorkMode.fromSuffix("A"))
        assertEquals(WorkMode.KSU, WorkMode.fromSuffix("B"))
    }

    @Test
    fun unknownModeWireFailsClosedWithoutFallingBackToLite() {
        // null/空/未知一律 null；"ULTRA"/"NORMAL" 是产品名，不是 wire 值。
        for (wire in listOf(null, "", " ", "C", "ULTRA", "NORMAL", "LITE_KSU", "0")) {
            assertNull("wire=$wire must not resolve", WorkMode.fromWire(wire))
        }
        for (suffix in listOf(null, "", "C", "a", "a ", "AB")) {
            assertNull("suffix=$suffix must not resolve", WorkMode.fromSuffix(suffix))
        }
    }

    @Test
    fun everyActionAndReasonPairFormatsAsOneGatedLine() {
        val reasons = ModeGateFormat.Reason.entries
        assertEquals(
            setOf(
                "UNDETERMINED",
                "LITE",
                "KSU",
                "STEALTH_MASKED",
                "PENDING_SWITCH",
                "PROBE_FAILED",
                "USER_CANCELLED",
                "COMPONENT_DISABLED",
                "NOT_APPLICABLE",
            ),
            reasons.map { it.wire }.toSet(),
        )
        assertEquals(
            setOf("allow", "skip", "deny"),
            ModeGateFormat.Action.entries.map { it.wire }.toSet(),
        )

        for (action in ModeGateFormat.Action.entries) {
            for (reason in reasons) {
                val line = ModeGateFormat.format(
                    ModeGateFormat.Event(
                        component = ModeComponentIds.APP_MODE_BOOTSTRAP,
                        action = action,
                        mode = "none",
                        state = "UNKNOWN",
                        boot = "",
                        pid = 0,
                        uid = 0,
                        reason = reason,
                    )
                )
                val label = "$action/$reason: $line"
                assertTrue(label, line.startsWith("mode.gating v=1 component=${ModeComponentIds.APP_MODE_BOOTSTRAP}"))
                assertTrue(label, line.contains(" action=${action.wire} "))
                assertTrue(label, line.endsWith(" reason=${reason.wire}"))
                assertFalse(label, line.contains('\n'))
                assertTrue(label, line.length <= ModeGateFormat.MAX_LENGTH)
            }
        }
    }
}
