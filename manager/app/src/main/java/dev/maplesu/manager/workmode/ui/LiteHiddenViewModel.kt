package dev.maplesu.manager.workmode.ui

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.SystemClock
import dev.maplesu.manager.liteweb.LiteWebAdminController
import dev.maplesu.manager.liteweb.RecoveryWebUiControl
import dev.maplesu.manager.liteweb.RecoveryWebUiState
import dev.maplesu.manager.liteweb.UltraEnvLiteWebDaemon
import dev.maplesu.manager.litehidden.HttpHiddenDaemonProbe
import dev.maplesu.manager.runtime.RootBackend
import dev.maplesu.manager.runtime.BoundedPageRead
import dev.maplesu.manager.runtime.isTransientPageReadCode
import dev.maplesu.manager.liteweb.RecoveryWebUiStatus
import kotlinx.coroutines.Job
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import androidx.compose.ui.graphics.ImageBitmap
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.maplesu.core.R
import com.maplesu.core.ksuApp
import com.maplesu.core.ui.component.OperationErrors
import com.maplesu.core.ui.screen.host.HostPickerPolicy
import com.maplesu.core.ui.screen.host.HiddenOperationProgress
import dev.maplesu.manager.litehidden.HiddenCardPhase
import dev.maplesu.manager.litehidden.HiddenFailure
import dev.maplesu.manager.litehidden.HiddenStepResult
import dev.maplesu.manager.runtime.ultra.UltraSdkLogging
import dev.maplesu.manager.workmode.ModeRuntime
import dev.maplesu.manager.litehidden.HiddenModePolicy
import dev.maplesu.manager.litehidden.LiteHiddenState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.isActive
import kotlinx.coroutines.withContext
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * 独立隐藏设置页的 IO/命令驱动（仅 LITE；一个主按钮 + 宿主选择）。
 *
 * 流程：点「开启隐藏模式」→ 打开「选择寄生应用」→ 选宿主 → 二次确认（宿主/端口/复制链接）
 * → 激活事务 → 真实状态读回。实际失败统一通过公告样式弹窗呈现。
 * 解除寄生保留恢复宿主 so / 撤销 su_auth / 停 daemon 的独立结果。
 */
class LiteHiddenViewModel : ViewModel() {

    private val _uiState = MutableStateFlow(LiteHiddenPageUi())
    val uiState: StateFlow<LiteHiddenPageUi> = _uiState.asStateFlow()

    /** WebUI token 只在内存（用于预览链接；不写日志/prefs）。 */
    private var webUiToken: String? = null

    /** 宿主图标缓存（内存；取不到就只显示名称/包名）。 */
    private val hostIcons = mutableMapOf<String, ImageBitmap>()

    private var hostLoadJob: Job? = null
    @Volatile private var hostRequest = 0L
    private var refreshJob: Job? = null
    private val hiddenStateReads = BoundedPageRead<HiddenPageSnapshot>()
    private val webUiStatusReads = BoundedPageRead<RecoveryWebUiStatus>()
    private val hostCandidateReads = BoundedPageRead<HostCandidateResult>()
    private var webUiStatusJob: Job? = null
    @Volatile private var webUiStatusRevision = 0L
    private val portSaveMutex = Mutex()
    private var portSaveJob: Job? = null
    @Volatile private var portEditRevision = 0L
    private var savedPortText: String? = null
    private val completedOperationDurations = mutableMapOf<String, Long>()
    private val webUiControl = RecoveryWebUiControl {
        dev.maplesu.manager.runtime.RootExec.execute(ksuApp, it)
    }

    init {
        refresh()
    }

    private fun beginOperation(key: String, stageRes: Int) = HiddenOperationProgress(
        SystemClock.elapsedRealtime(), stageRes, completedOperationDurations[key],
    )

    private fun rememberCompletedOperation(key: String, progress: HiddenOperationProgress?) {
        if (progress == null) return
        val elapsed = SystemClock.elapsedRealtime() - progress.startedAtElapsedMs
        if (elapsed > 0L) completedOperationDurations[key] = elapsed
    }

    fun refresh(reportErrors: Boolean = false) {
        val card = _uiState.value
        if (refreshJob?.isActive == true || card.hostPicker.visible || card.deactivate.visible ||
            card.preparingLink || card.stoppingWebUi || card.confirmStopWebUi) return
        _uiState.update { it.copy(checkingState = true,
            statusRes = R.string.ui_polish_hidden_reading) }
        refreshJob = viewModelScope.launch {
            val revision = webUiStatusRevision
            val portRevision = portEditRevision
            val portWriteActive = portSaveJob?.isActive == true
            var readFailure: Throwable? = null
            try {
                webUiStatusJob?.join()
                val mode = dev.maplesu.manager.workmode.ModeRuntime.active
                    ?: dev.maplesu.manager.workmode.ModeRuntime.awaitActivated(5_000L)
                val activation = ModeRuntime.activation
                val snapshot = runCatching {
                    hiddenStateReads.read(listOf(activation, revision, Any()),
                        retryIf = { isTransientPageReadCode(it.failure) }) {
                        check(ModeRuntime.activation === activation && revision == webUiStatusRevision) {
                            "PAGE_QUERY_CONTEXT_CHANGED"
                        }
                        var failure: String? = null
                        val state = when (mode) {
                            dev.maplesu.manager.workmode.WorkMode.LITE ->
                                LiteHiddenRuntimeProxy.queryReadState().also { failure = it.failure }.state

                            // B 也一样：读不到就说"未知"，不要用 isEnabled()（读失败 → false）冒充"未开启"。
                            dev.maplesu.manager.workmode.WorkMode.KSU -> when (
                                com.maplesu.core.ui.security.Stealth.state()
                            ) {
                                com.maplesu.core.ui.security.Stealth.State.ON -> LiteHiddenState.ON
                                com.maplesu.core.ui.security.Stealth.State.OFF -> LiteHiddenState.OFF
                                else -> LiteHiddenState.UNKNOWN
                            }

                            null -> LiteHiddenState.UNKNOWN
                        }
                        HiddenPageSnapshot(
                            state = state,
                            port = if (mode == dev.maplesu.manager.workmode.WorkMode.LITE) {
                                LiteHiddenRuntimeProxy.preferredPort()
                            } else {
                                dev.maplesu.manager.litehidden.NormalHiddenEnv.configuredPort()
                                    ?: LiteHiddenRuntimeProxy.preferredPort()
                            },
                            cachedUrl = if (mode == dev.maplesu.manager.workmode.WorkMode.LITE && state != LiteHiddenState.UNKNOWN)
                                LiteHiddenRuntimeProxy.webUiRecoveryLink() else null,
                            activeHost = if (mode == dev.maplesu.manager.workmode.WorkMode.LITE) LiteHiddenRuntimeProxy.activeHostPackage() else "",
                            failure = failure,
                        )
                    }
                }.getOrElse { error ->
                    if (error is CancellationException) throw error
                    readFailure = error
                    HiddenPageSnapshot(LiteHiddenState.UNKNOWN, LiteHiddenRuntimeProxy.preferredPort(), null, "")
                }
                if (ModeRuntime.activation !== activation || revision != webUiStatusRevision) return@launch
                val ui = _uiState.value
                if (ui.hostPicker.visible || ui.deactivate.visible || ui.preparingLink ||
                    ui.stoppingWebUi) return@launch
                if (mode == dev.maplesu.manager.workmode.WorkMode.LITE)
                    com.maplesu.core.ui.security.LiteHiddenRuntime.update(snapshot.state)
                if (!ui.webUiLinkAvailable) {
                    webUiToken = tokenOf(snapshot.cachedUrl)
                    prefixOf(snapshot.cachedUrl)?.let { webUiPrefix = it }
                }
                if (reportErrors) {
                    readFailure?.let { reportFailure(R.string.lite_hidden_title, failureDetail("HIDDEN_STATE_READ_FAILED", error = it)) }
                }
                val status = LiteHiddenStatusPolicy.status(snapshot.state)
                val applyPort = readFailure == null && !portWriteActive && portRevision == portEditRevision && portSaveJob?.isActive != true
                if (applyPort) savedPortText = snapshot.port.toString()
                _uiState.update {
                    it.copy(
                        // Only an observed ON state may close this page.
                        status = status,
                        statusRes = LiteHiddenStatusPolicy.statusRes(snapshot.state),
                        // Unknown observations retain the page and its real operation entry.
                        hidden = status == LiteHiddenStatus.ON,
                        phase = HiddenCardPhase.UNHIDDEN,
                        portText = if (it.webUiLinkAvailable || !applyPort) it.portText else snapshot.port.toString(),
                        portValid = if (it.webUiLinkAvailable || !applyPort) it.portValid else HiddenModePolicy.validatePort(snapshot.port.toString()).valid,
                        webUiLink = if (it.webUiLinkAvailable || !applyPort) it.webUiLink else previewLinkFor(snapshot.port.toString()),
                        failureRes = null,
                        activeHost = snapshot.activeHost,
                    )
                }
            } finally {
                _uiState.update { it.copy(checkingState = false) }
                // The listener uses the same serialized root channel. Read it after state.
                if (isActive && revision == webUiStatusRevision) refreshWebUiStatus()
            }
        }
    }

    /** Read the listener itself; the legacy RootService is a different process. */
    fun refreshWebUiStatus(reportErrors: Boolean = false) {
        val ui = _uiState.value
        if (webUiStatusJob?.isActive == true || ui.checkingState || ui.stoppingWebUi || ui.preparingLink ||
            ui.hostPicker.isRunning || ui.deactivate.running) return
        val revision = webUiStatusRevision
        val activation = ModeRuntime.activation
        _uiState.update { it.copy(checkingWebUi = true) }
        webUiStatusJob = viewModelScope.launch {
            try {
                val status = webUiStatusReads.read(listOf(activation, revision, Any()),
                    retryIf = { isTransientPageReadCode(it.error) }) {
                    check(ModeRuntime.activation === activation && revision == webUiStatusRevision) {
                        "PAGE_QUERY_CONTEXT_CHANGED"
                    }
                    webUiControl.status()
                }
                if (ModeRuntime.activation !== activation || revision != webUiStatusRevision) return@launch
                _uiState.update {
                    val running = status.state == RecoveryWebUiState.RUNNING
                    it.copy(webUiState = status.state, checkingWebUi = false,
                        webUiLinkAvailable = it.webUiLinkAvailable && running,
                        recoveryLinkSaved = it.recoveryLinkSaved && running,
                        confirmStopWebUi = it.confirmStopWebUi && running)
                }
                if (reportErrors && status.state == RecoveryWebUiState.UNKNOWN && status.error.isNotBlank()) {
                    reportFailure(R.string.webui_control_title, status.error)
                }
            } catch (error: Exception) {
                if (error is CancellationException) throw error
                if (reportErrors && revision == webUiStatusRevision) {
                    reportFailure(R.string.webui_control_title, failureDetail("WEBUI_STATUS_FAILED", error = error))
                }
            } finally {
                if (revision == webUiStatusRevision) _uiState.update { it.copy(checkingWebUi = false) }
            }
        }
    }

    fun retryWebUiStatus() = refreshWebUiStatus(reportErrors = true)

    private fun invalidateWebUiStatusRead() {
        webUiStatusRevision++
        webUiStatusJob?.cancel()
        webUiStatusJob = null
    }

    fun requestStopWebUi() {
        val ui = _uiState.value
        if (ui.webUiState != RecoveryWebUiState.RUNNING || ui.checkingWebUi || ui.stoppingWebUi ||
            ui.preparingLink || ui.hostPicker.isRunning || ui.deactivate.running) return
        _uiState.update { it.copy(confirmStopWebUi = true, webUiStopFailed = false) }
    }

    fun dismissStopWebUi() {
        if (_uiState.value.stoppingWebUi) return
        _uiState.update { it.copy(confirmStopWebUi = false) }
    }

    fun confirmStopWebUi() {
        val ui = _uiState.value
        if (!ui.confirmStopWebUi || ui.webUiState != RecoveryWebUiState.RUNNING ||
            ui.checkingWebUi || ui.stoppingWebUi || ui.preparingLink ||
            ui.hostPicker.isRunning || ui.deactivate.running) return
        invalidateWebUiStatusRead()
        _uiState.update { it.copy(stoppingWebUi = true, checkingWebUi = false, webUiStopFailed = false,
            webUiStopProgress = beginOperation("stop-webui", R.string.webui_control_stopping),
            webUiState = RecoveryWebUiState.UNKNOWN,
            webUiLinkAvailable = false, recoveryLinkSaved = false) }
        viewModelScope.launch {
            try {
                val status = withContext(Dispatchers.IO) { webUiControl.stop() }
                val stopped = status.state == RecoveryWebUiState.STOPPED
                if (stopped) rememberCompletedOperation("stop-webui", _uiState.value.webUiStopProgress)
                _uiState.update {
                    it.copy(stoppingWebUi = false, confirmStopWebUi = false, webUiState = status.state,
                        webUiStopFailed = !stopped, webUiLinkAvailable = false, recoveryLinkSaved = false)
                }
                if (!stopped) reportFailure(R.string.webui_control_stop, status.error.ifBlank { "STOP_VERIFY_FAILED" })
            } catch (error: Exception) {
                if (error is CancellationException) throw error
                _uiState.update { it.copy(webUiStopFailed = true) }
                reportFailure(R.string.webui_control_stop, failureDetail("WEBUI_STOP_FAILED", error = error))
            } finally {
                _uiState.update { it.copy(stoppingWebUi = false, confirmStopWebUi = false, webUiStopProgress = null) }
            }
        }
    }

    /** 隐藏页刷新结果（状态三态 + 端口 + 缓存的恢复链接）。 */
    private data class HiddenPageSnapshot(
        val state: LiteHiddenState,
        val port: Int,
        val cachedUrl: String?,
        val activeHost: String,
        val failure: String? = null,
    )

    // ── 开启：选择寄生应用 ────────────────────────────────────────────────

    /** 主按钮：先做与策略一致的裁决，通过后打开宿主选择页（不直接激活）。 */
    fun onClickEnable() {
        val card = _uiState.value
        val input = HiddenModePolicy.validatePort(card.portText)
        if (!card.enableButtonEnabled || card.stoppingWebUi || card.preparingLink ||
            card.confirmStopWebUi || card.deactivate.visible || !input.valid || card.hostPicker.visible) return
        _uiState.update {
            it.copy(phase = HiddenCardPhase.UNHIDDEN, failureRes = null,
                hostPicker = HostPickerPolicy.open(it.hostPicker, card.portText, input.valid)
                    .copy(progress = beginOperation("load-hosts", R.string.host_picker_loading)))
        }
        loadHosts()
    }

    fun onSelectHost(packageName: String) {
        _uiState.update { it.copy(hostPicker = HostPickerPolicy.select(it.hostPicker, packageName)) }
    }

    fun onHostSearchQueryChange(query: String) {
        _uiState.update { it.copy(hostPicker = HostPickerPolicy.search(it.hostPicker, query)) }
    }

    /** 「下一步」：未选宿主时无效果（按钮本身也禁用）。 */
    fun onHostNext() {
        _uiState.update { it.copy(hostPicker = HostPickerPolicy.next(it.hostPicker)) }
        if (_uiState.value.hostPicker.isConfirming && !_uiState.value.webUiLinkAvailable) prepareRecoveryLink()
    }

    fun onHostBackToList() {
        _uiState.update { it.copy(hostPicker = HostPickerPolicy.backToList(it.hostPicker)) }
    }

    fun onDismissHostPicker() {
        if (_uiState.value.hostPicker.isRunning) return
        hostRequest++
        hostLoadJob?.cancel()
        _uiState.update {
            it.copy(hostPicker = HostPickerPolicy.dismiss(it.hostPicker), phase = HiddenCardPhase.UNHIDDEN)
        }
    }

    fun onRetryHostLoad() {
        if (!_uiState.value.hostPicker.visible) return
        _uiState.update {
            it.copy(hostPicker = HostPickerPolicy.open(it.hostPicker, it.portText, it.portValid)
                .copy(progress = beginOperation("load-hosts", R.string.host_picker_loading)))
        }
        loadHosts()
    }

    /** 宿主图标（未加载到 → null，UI 回退为名称首字）。 */
    fun hostIcon(packageName: String): ImageBitmap? = hostIcons[packageName]

    private fun loadHosts() {
        val request = ++hostRequest
        val activation = ModeRuntime.activation
        hostLoadJob?.cancel()
        hostLoadJob = viewModelScope.launch {
            var loadError: Throwable? = null
            val result = runCatching {
                hostCandidateReads.read(listOf(activation, request),
                    retryIf = { isTransientPageReadCode(it.code) }) {
                    check(ModeRuntime.activation === activation && request == hostRequest) {
                        "PAGE_QUERY_CONTEXT_CHANGED"
                    }
                    LiteHiddenRuntimeProxy.hostCandidates(context())
                }
            }.onFailure {
                if (it is CancellationException) throw it
                loadError = it
            }.getOrNull()
            if (ModeRuntime.activation !== activation || request != hostRequest ||
                !_uiState.value.hostPicker.visible) return@launch
            if (result == null || !result.ok) {
                val failure = result?.failure ?: HiddenFailure.HOST_SCAN_FAILED
                _uiState.update { it.copy(hostPicker = HostPickerPolicy.loadFailed(it.hostPicker,
                    failure.wire, LiteHiddenRuntimeProxy.failureMessageRes(failure))) }
                reportFailure(R.string.host_picker_title, failureDetail(result?.code?.ifBlank { failure.wire } ?: failure.wire, error = loadError))
                return@launch
            }
            hostIcons.clear()
            hostIcons.putAll(result.icons)
            rememberCompletedOperation("load-hosts", _uiState.value.hostPicker.progress)
            _uiState.update { it.copy(hostPicker = HostPickerPolicy.loaded(it.hostPicker, result.candidates)) }
        }
    }

    // ── 二次确认 → 激活事务 ───────────────────────────────────────────────

    /** 二次确认：未选宿主/端口非法 → 无效果（按钮同样禁用）。 */
    fun onConfirmActivate() {
        val card = _uiState.value
        val picker = card.hostPicker
        if (!card.canActivate || card.stoppingWebUi || card.confirmStopWebUi || card.deactivate.visible) return
        val host = picker.selectedPackage
        val port = HiddenModePolicy.validatePort(picker.portText).value
        if (port == null) {
            val res = LiteHiddenRuntimeProxy.failureMessageRes(HiddenFailure.INVALID_PORT)
            _uiState.update {
                it.copy(
                    phase = HiddenCardPhase.FAILED,
                    portValid = false,
                    failureRes = res,
                    hostPicker = HostPickerPolicy.fail(it.hostPicker, HiddenFailure.INVALID_PORT.wire, res),
                )
            }
            return
        }
        invalidateWebUiStatusRead()
        _uiState.update {
            it.copy(
                phase = HiddenCardPhase.ENABLING,
                failureRes = null,
                checkingWebUi = false,
                hostPicker = HostPickerPolicy.startRunning(it.hostPicker,
                    beginOperation("activate:$host", R.string.host_picker_running)),
            )
        }
        viewModelScope.launch {
            var activationError: Throwable? = null
            val result = withContext(Dispatchers.IO) {
                runCatching { LiteHiddenRuntimeProxy.activate(host, port) }
                    .onFailure {
                        if (it is CancellationException) throw it
                        activationError = it
                    }.getOrNull()
            }
            if (result != null && result.success) {
                rememberCompletedOperation("activate:$host", _uiState.value.hostPicker.progress)
                tokenOf(result.recoveryUrl)?.let { webUiToken = it }
                prefixOf(result.recoveryUrl)?.let { webUiPrefix = it }
                _uiState.update {
                    it.copy(
                        status = LiteHiddenStatus.ON,
                        hidden = true,
                        statusRes = R.string.lite_hidden_status_on,
                        phase = HiddenCardPhase.UNHIDDEN,
                        activeHost = host,
                        webUiLink = result.recoveryUrl.takeIf { url -> url.isNotBlank() }
                            ?: previewLinkFor(it.portText),
                        hostPicker = HostPickerPolicy.dismiss(it.hostPicker),
                    )
                }
                return@launch
            }
            val failure = result?.failure ?: HiddenFailure.UNKNOWN
            val res = LiteHiddenRuntimeProxy.failureMessageRes(failure)
            reportFailure(R.string.lite_hidden_confirm_enable,
                ksuApp.getString(res) + "\n" + failureDetail(result?.code?.ifBlank { failure.wire } ?: failure.wire,
                    result?.steps.orEmpty(), activationError))
            // 失败 ≠ 已知关闭：按运行时真实状态写文案（UNKNOWN 就说"状态未知"，不冒充"未开启"）。
            val failedState = LiteHiddenRuntimeProxy.currentState()
            val failedStatus = LiteHiddenStatusPolicy.status(failedState)
            val failedHost = withContext(Dispatchers.IO) { LiteHiddenRuntimeProxy.activeHostPackage() }
            _uiState.update {
                it.copy(
                    phase = HiddenCardPhase.FAILED,
                    status = failedStatus,
                    hidden = failedStatus == LiteHiddenStatus.ON,
                    statusRes = LiteHiddenStatusPolicy.statusRes(failedState),
                    failureRes = res,
                    activeHost = failedHost,
                    webUiLink = result?.recoveryUrl?.takeIf { url -> url.isNotBlank() } ?: it.webUiLink,
                    webUiLinkAvailable = result?.recoveryUrl?.isNotBlank() == true,
                    recoveryLinkSaved = result?.recoveryUrl?.isNotBlank() == true && it.recoveryLinkSaved,
                    linkFailure = true,
                    hostPicker = HostPickerPolicy.fail(it.hostPicker, failure.wire, res, result?.steps.orEmpty()),
                )
            }
            refreshWebUiStatus()
        }
    }

    // ── 解除寄生 ──────────────────────────────────────────────────────────

    fun onDeactivateClick() {
        val card = _uiState.value
        val host = card.activeHost
        if (host.isBlank() || card.preparingLink || card.stoppingWebUi || card.confirmStopWebUi ||
            card.hostPicker.isRunning || card.deactivate.running) return
        _uiState.update {
            it.copy(deactivate = HostPickerPolicy.deactivateOpen(it.deactivate, host))
        }
    }

    fun onDismissDeactivate() {
        if (_uiState.value.deactivate.running) return
        _uiState.update { it.copy(deactivate = HostPickerPolicy.deactivateDismiss(it.deactivate)) }
    }

    fun onConfirmDeactivate() {
        val card = _uiState.value
        val deactivate = card.deactivate
        if (!deactivate.visible || deactivate.running || deactivate.doneRes != null ||
            card.preparingLink || card.stoppingWebUi || card.confirmStopWebUi || card.hostPicker.isRunning) return
        val host = card.activeHost
        if (host.isBlank()) return
        invalidateWebUiStatusRead()
        _uiState.update {
            it.copy(deactivate = HostPickerPolicy.deactivateRunning(it.deactivate,
                beginOperation("deactivate:$host", R.string.lite_hidden_deactivate_running)),
                checkingWebUi = false, confirmStopWebUi = false,
                webUiState = RecoveryWebUiState.UNKNOWN,
                webUiLinkAvailable = false, recoveryLinkSaved = false)
        }
        viewModelScope.launch {
            var deactivationError: Throwable? = null
            val result = withContext(Dispatchers.IO) {
                runCatching { LiteHiddenRuntimeProxy.deactivate(host) }
                    .onFailure {
                        if (it is CancellationException) throw it
                        deactivationError = it
                    }.getOrNull()
            }
            val ok = result?.success == true
            val failure = result?.failure ?: HiddenFailure.DEACTIVATE_FAILED
            if (ok) {
                rememberCompletedOperation("deactivate:$host", _uiState.value.deactivate.progress)
                _uiState.update {
                    it.copy(
                        status = LiteHiddenStatus.OFF,
                        hidden = false,
                        statusRes = R.string.lite_hidden_status_off,
                        activeHost = "",
                        deactivate = HostPickerPolicy.deactivateFinished(
                            it.deactivate,
                            success = true,
                            doneRes = R.string.lite_hidden_deactivate_ok,
                            steps = result?.steps.orEmpty(),
                        ),
                    )
                }
                refreshWebUiStatus()
                return@launch
            }
            val res = LiteHiddenRuntimeProxy.failureMessageRes(failure)
            _uiState.update {
                it.copy(
                    deactivate = HostPickerPolicy.deactivateFinished(
                        it.deactivate,
                        success = false,
                        doneRes = R.string.lite_hidden_deactivate_ok,
                        failureCode = failure.wire,
                        failureRes = res,
                        steps = result?.steps.orEmpty(),
                    ).copy(visible = false),
                )
            }
            reportFailure(R.string.lite_hidden_deactivate,
                ksuApp.getString(res) + "\n" + failureDetail(result?.code?.ifBlank { failure.wire } ?: failure.wire,
                    result?.steps.orEmpty(), deactivationError, includeCompleted = true) +
                    "\nfailedStep=${result?.failedStep.orEmpty()} retryableStep=${result?.retryableStep.orEmpty()}" +
                    "\nhostSoRestored=${result?.hostSoRestored} suAuthRevoked=${result?.suAuthRevoked} daemonStopped=${result?.daemonStopped}")
            refreshWebUiStatus()
        }
    }

    // ── 端口 / 链接 ───────────────────────────────────────────────────────

    fun onPortChange(text: String) {
        if (_uiState.value.preparingLink || _uiState.value.stoppingWebUi || _uiState.value.hostPicker.visible) return
        val digits = text.filter { it.isDigit() }.take(5)
        val input = HiddenModePolicy.validatePort(digits)
        val revision = ++portEditRevision
        val activation = ModeRuntime.activation
        _uiState.update {
            it.copy(
                portText = digits,
                portValid = input.valid,
                webUiLink = previewLinkFor(digits),
                webUiLinkAvailable = false,
                recoveryLinkSaved = false,
                linkPortAdjusted = false,
                linkFailure = false,
            )
        }
        if (input.valid && input.value != null) {
            portSaveJob = viewModelScope.launch {
                portSaveMutex.withLock {
                    if (revision != portEditRevision || activation !== ModeRuntime.activation) return@withLock
                    val previousPort = savedPortText
                    val (rollback, result) = withContext(Dispatchers.IO) {
                        val persisted = previousPort ?: runCatching { LiteHiddenRuntimeProxy.preferredPort().toString() }
                            .onFailure { if (it is CancellationException) throw it }.getOrNull()
                        if (revision != portEditRevision || activation !== ModeRuntime.activation) return@withContext null
                        persisted to runCatching { LiteHiddenRuntimeProxy.setPreferredPort(input.value) }
                            .onFailure { if (it is CancellationException) throw it }
                    } ?: return@withLock
                    if (activation !== ModeRuntime.activation) return@withLock
                    if (result.getOrDefault(false)) {
                        savedPortText = digits
                    } else if (revision == portEditRevision) {
                        if (rollback != null) _uiState.update { it.copy(portText = rollback, portValid = true,
                            webUiLink = previewLinkFor(rollback)) }
                        reportFailure(R.string.lite_hidden_webui_port,
                            failureDetail("PORT_SAVE_FAILED", error = result.exceptionOrNull()))
                    }
                }
            }
        }
    }

    /** Preparing a recovery entry starts the existing daemon, never the hidden transaction. */
    fun prepareRecoveryLink() {
        val card = _uiState.value
        val requestedPort = HiddenModePolicy.validatePort(card.portText).value ?: return
        if (card.checkingState || card.preparingLink || card.stoppingWebUi || !card.portValid || card.hostPicker.isRunning ||
            card.deactivate.visible || card.confirmStopWebUi ||
            dev.maplesu.manager.workmode.ModeRuntime.active != dev.maplesu.manager.workmode.WorkMode.LITE) return
        invalidateWebUiStatusRead()
        _uiState.update { it.copy(preparingLink = true, webUiLinkAvailable = false,
            recoveryProgress = beginOperation("prepare-link", R.string.ui_polish_link_preparing),
            recoveryLinkSaved = false, linkFailure = false, checkingWebUi = false,
            webUiState = RecoveryWebUiState.UNKNOWN) }
        viewModelScope.launch {
            try {
                var stage = "config"
                var failure = "LITEWEB_PREPARE_FAILED"
                var preparationError: Throwable? = null
                val prepared = withContext(Dispatchers.IO) {
                    runCatching {
                        val controller = LiteWebAdminController(ksuApp)
                        val info = controller.preparePreviewUrl(requestedPort) ?: run {
                            failure = controller.previewError().ifEmpty { "LITEWEB_CONFIG_UNAVAILABLE" }
                            return@runCatching null
                        }
                        stage = "existing_probe"
                        _uiState.update { it.copy(recoveryProgress = it.recoveryProgress?.copy(stageRes = R.string.lite_hidden_step_webui_ping)) }
                        val existing = controller.url().orEmpty()
                        val existingToken = tokenOf(existing)
                        val existingPrefix = prefixOf(existing) ?: dev.maplesu.manager.litehidden.ParasitePaths.WEBUI_PATH_PREFIX
                        val existingPort = runCatching { Uri.parse(existing).port }.getOrDefault(-1)
                        if (existingPort == requestedPort && existingToken != null &&
                            HttpHiddenDaemonProbe().ping(existingPort, existingToken, existingPrefix)) {
                            return@runCatching existing to existingPort
                        }
                        // The hidden transaction reuses only the recovery daemon. Kernel RootService
                        // serves a different endpoint, so use the existing daemon API for that branch.
                        stage = "daemon_start"
                        _uiState.update { it.copy(recoveryProgress = it.recoveryProgress?.copy(stageRes = R.string.lite_hidden_step_webui_start)) }
                        val listener = if (LiteHiddenRecoveryLinkPolicy.usesDirectDaemon(controller.rootBackend() == RootBackend.LITE_KERNEL)) {
                            UltraEnvLiteWebDaemon.default().start(ksuApp).let {
                                failure = it.code.ifEmpty { "LITEWEB_DAEMON_START_FAILED" }
                                it.started to it.port
                            }
                        } else {
                            controller.startForRecovery().let {
                                failure = it.error.ifEmpty { "LITEWEB_DAEMON_START_FAILED" }
                                it.running to it.port
                            }
                        }
                        val (started, actualPort) = listener
                        if (!started || actualPort == null) return@runCatching null
                        if (actualPort != requestedPort) {
                            failure = "LITEWEB_PORT_READBACK_MISMATCH"
                            return@runCatching null
                        }
                        stage = "authenticated_probe"
                        _uiState.update { it.copy(recoveryProgress = it.recoveryProgress?.copy(stageRes = R.string.lite_hidden_step_webui_ping)) }
                        failure = "LITEWEB_DAEMON_PING_FAILED"
                        repeat(6) {
                            val link = controller.url().orEmpty()
                            val token = tokenOf(link)
                            val prefix = prefixOf(link) ?: dev.maplesu.manager.litehidden.ParasitePaths.WEBUI_PATH_PREFIX
                            val port = runCatching { Uri.parse(link).port }.getOrDefault(info.port)
                            if (port == requestedPort && token != null && LiteHiddenRecoveryLinkPolicy.isReady(started, actualPort, port,
                                    HttpHiddenDaemonProbe().ping(port, token, prefix))) return@runCatching link to port
                            delay(150)
                        }
                        null
                    }.onFailure {
                        if (it is kotlinx.coroutines.CancellationException) throw it
                        failure = "LITEWEB_PREPARE_EXCEPTION_${it.javaClass.simpleName}"
                        preparationError = it
                    }.getOrNull()
                }
                if (prepared == null) {
                    // Record only fixed stage/code fields, never URLs, tokens or root output.
                    android.util.Log.w("MapleSUHidden", "recovery-link stage=$stage code=$failure")
                    reportFailure(R.string.ui_polish_link_prepare, "stage=$stage\n" + failureDetail(failure, error = preparationError))
                    _uiState.update { it.copy(preparingLink = false, linkFailure = true,
                        webUiState = RecoveryWebUiState.UNKNOWN,
                        webUiLinkAvailable = false, recoveryLinkSaved = false) }
                    refreshWebUiStatus()
                    return@launch
                }
                val (link, port) = prepared
                webUiToken = tokenOf(link)
                prefixOf(link)?.let { webUiPrefix = it }
                val portSaved = withContext(Dispatchers.IO) {
                    runCatching { LiteHiddenRuntimeProxy.setPreferredPort(port) }
                        .onFailure { if (it is CancellationException) throw it }
                }
                if (portSaved.getOrDefault(false)) savedPortText = port.toString()
                else reportFailure(R.string.lite_hidden_webui_port,
                    failureDetail("PORT_SAVE_FAILED", error = portSaved.exceptionOrNull()))
                rememberCompletedOperation("prepare-link", _uiState.value.recoveryProgress)
                _uiState.update {
                    it.copy(preparingLink = false, webUiLink = link, webUiLinkAvailable = true,
                        webUiState = RecoveryWebUiState.RUNNING, checkingWebUi = false, webUiStopFailed = false,
                        portText = port.toString(), portValid = true, linkPortAdjusted = card.portText != port.toString(),
                        hostPicker = it.hostPicker.copy(portText = port.toString(), portValid = true))
                }
            } finally {
                _uiState.update { it.copy(preparingLink = false, recoveryProgress = null) }
            }
        }
    }

    fun onCopyRecoveryLink() = copyPreviewLink()

    /** Copy only a verified recovery entry; credentials remain in memory/clipboard. */
    fun copyPreviewLink() {
        val card = _uiState.value
        val link = card.webUiLink
        if (!card.webUiLinkAvailable || link.isBlank() || link == "—") {
            reportFailure(R.string.lite_hidden_copy_link, ksuApp.getString(R.string.lite_hidden_no_link))
            return
        }
        runCatching {
            val cm = ksuApp.getSystemService(Context.CLIPBOARD_SERVICE) as android.content.ClipboardManager
            cm.setPrimaryClip(android.content.ClipData.newPlainText("MapleSU", link))
        }.onSuccess {
            _uiState.update { it.copy(recoveryLinkSaved = true) }
        }.onFailure {
            if (it is CancellationException) throw it
            reportFailure(R.string.lite_hidden_copy_link, failureDetail("CLIPBOARD_WRITE_FAILED", error = it))
        }
    }

    fun openRecoveryLink() {
        val card = _uiState.value
        if (!card.webUiLinkAvailable) return
        runCatching {
            ksuApp.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(card.webUiLink)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        }.onFailure {
            if (it is CancellationException) throw it
            reportFailure(R.string.ui_polish_link_open, failureDetail("RECOVERY_LINK_OPEN_FAILED", error = it))
        }
    }

    private fun reportFailure(operationRes: Int, detail: String) {
        val redacted = detail.replace(Regex("(/[a-z0-9]{4,32}/)[0-9a-fA-F]{16,}"), "$1<REDACTED>")
        OperationErrors.report(ksuApp.getString(operationRes), UltraSdkLogging.redact(redacted))
    }

    private fun failureDetail(code: String, steps: List<HiddenStepResult> = emptyList(), error: Throwable? = null,
                              includeCompleted: Boolean = false): String =
        buildString {
            append(code)
            steps.filter { includeCompleted || !it.ok }.forEach { step ->
                append("\nstep=${step.step} ok=${step.ok} code=${step.code}")
                if (step.detail.isNotBlank()) append("\n${step.detail}")
            }
            error?.let { append("\n${it.javaClass.simpleName}: ${it.message.orEmpty()}") }
        }

    /** 链接只读预览：token 只在内存；不可用显示 "—"（不启动 daemon）。 */
    private fun previewLinkFor(port: String): String =
        HiddenModePolicy.webUiLinkPreview(port, webUiToken, webUiPrefix)

    private var webUiPrefix: String = dev.maplesu.manager.litehidden.ParasitePaths.WEBUI_PATH_PREFIX

    private fun prefixOf(url: String?): String? =
        Regex("http://127\\.0\\.0\\.1:[0-9]+/([a-z0-9]{4,32})/[0-9a-fA-F]{16,}")
            .find(url.orEmpty())?.groupValues?.getOrNull(1)

    private fun tokenOf(url: String?): String? =
        Regex("/[a-z0-9]{4,32}/([0-9a-fA-F]{16,})").find(url.orEmpty())?.groupValues?.getOrNull(1)

    private fun context(): Context = ksuApp
}
