package com.maplesu.core.ui.viewmodel

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import com.maplesu.core.data.repository.SettingsRepository
import com.maplesu.core.data.repository.SettingsRepositoryImpl
import com.maplesu.core.ui.util.SulogEntry
import com.maplesu.core.ui.util.SulogEventFilter
import com.maplesu.core.ui.util.SulogFile
import com.maplesu.core.ui.util.SulogFileCleanAction
import com.maplesu.core.ui.util.buildVisibleSulogEntries
import com.maplesu.core.ui.util.cleanSulogFile
import com.maplesu.core.ui.util.defaultSulogEventFilters
import com.maplesu.core.ui.util.deleteSulogFile
import com.maplesu.core.ui.util.listSulogFiles
import com.maplesu.core.ui.util.parseSulogLines
import com.maplesu.core.ui.util.readSulogFile
import com.maplesu.core.ui.util.resolveSulogFileCleanAction
import dev.maplesu.manager.runtime.BoundedPageRead
import dev.maplesu.manager.runtime.isTransientPageReadCode
import dev.maplesu.manager.workmode.ModeRuntime

data class SulogUiState(
    val isLoading: Boolean = true,
    val isRefreshing: Boolean = false,
    val sulogStatus: String = "",
    val isSulogEnabled: Boolean = false,
    val searchText: String = "",
    val selectedFilters: Set<SulogEventFilter> = defaultSulogEventFilters(),
    val files: List<SulogFile> = emptyList(),
    val selectedFilePath: String? = null,
    val entries: List<SulogEntry> = emptyList(),
    val visibleEntries: List<SulogEntry> = emptyList(),
    val errorMessage: String? = null,
)

class SulogViewModel(
    private val repo: SettingsRepository = SettingsRepositoryImpl(),
) : ViewModel() {
    private val _uiState = MutableStateFlow(SulogUiState())
    val uiState: StateFlow<SulogUiState> = _uiState.asStateFlow()
    private val entriesFlow = MutableStateFlow<List<SulogEntry>>(emptyList())
    private val searchTextFlow = MutableStateFlow("")
    private val selectedFiltersFlow = MutableStateFlow(defaultSulogEventFilters())

    private var refreshJob: Job? = null
    @Volatile private var refreshRequest: Any = Any()
    private val pageReads = BoundedPageRead<SulogReadSnapshot>()

    private data class SulogReadSnapshot(
        val status: String,
        val enabled: Boolean,
        val files: List<SulogFile>,
        val selectedFile: SulogFile?,
        val lines: List<String>,
    )

    init {
        val savedFilters = repo.suLogFilters
            ?.mapNotNull { raw -> SulogEventFilter.entries.firstOrNull { it.name == raw } }
            ?.toSet()
            ?.ifEmpty { defaultSulogEventFilters() }
            ?: defaultSulogEventFilters()
        selectedFiltersFlow.value = savedFilters
        _uiState.update { it.copy(selectedFilters = savedFilters) }

        viewModelScope.launch(Dispatchers.Default) {
            combine(entriesFlow, searchTextFlow, selectedFiltersFlow) { entries, searchText, selectedFilters ->
                buildVisibleSulogEntries(entries, searchText, selectedFilters)
            }.collect { visibleEntries ->
                _uiState.update { it.copy(visibleEntries = visibleEntries) }
            }
        }
    }

    fun refresh(preferredFilePath: String? = _uiState.value.selectedFilePath) {
        val activation = ModeRuntime.activation
        val request = Any().also { refreshRequest = it }
        refreshJob?.cancel()
        refreshJob = viewModelScope.launch(Dispatchers.IO) {
            _uiState.update { it.copy(isLoading = true, errorMessage = null) }
            runCatching {
                val snapshot = pageReads.read(listOf(activation, request, preferredFilePath),
                    retryIf = { isTransientPageReadCode(it.status) }) {
                    check(ModeRuntime.activation === activation && refreshRequest === request) { "PAGE_QUERY_CONTEXT_CHANGED" }
                    val sulogStatus = repo.getSulogStatus()
                    val isSulogEnabled = if (sulogStatus == "forced") {
                        repo.getSulogValue() == 1L
                    } else {
                        repo.getSulogPersistValue() == 1L
                    }
                    val files = listSulogFiles()
                    check(ModeRuntime.activation === activation && refreshRequest === request) { "PAGE_QUERY_CONTEXT_CHANGED" }
                    val selectedFile = when {
                        files.isEmpty() -> null
                        preferredFilePath != null -> files.firstOrNull { it.path == preferredFilePath } ?: files.first()
                        else -> files.first()
                    }
                    SulogReadSnapshot(sulogStatus, isSulogEnabled, files, selectedFile,
                        selectedFile?.let { readSulogFile(it.path) }.orEmpty())
                }
                if (ModeRuntime.activation !== activation || refreshRequest !== request) return@launch
                val entries = parseSulogLines(snapshot.lines)
                val currentState = _uiState.value
                currentCoroutineContext().ensureActive()
                entriesFlow.value = entries
                SulogUiState(
                    isLoading = false,
                    sulogStatus = snapshot.status,
                    isSulogEnabled = snapshot.enabled,
                    searchText = currentState.searchText,
                    selectedFilters = currentState.selectedFilters,
                    files = snapshot.files,
                    selectedFilePath = snapshot.selectedFile?.path,
                    entries = entries,
                    visibleEntries = currentState.visibleEntries,
                )
            }.onSuccess { state ->
                if (ModeRuntime.activation === activation && refreshRequest === request) _uiState.value = state
            }.onFailure { error ->
                if (error is kotlinx.coroutines.CancellationException) {
                    throw error
                }
                if (ModeRuntime.activation !== activation || refreshRequest !== request) return@launch
                _uiState.update {
                    it.copy(
                        isLoading = false,
                        errorMessage = error.message,
                    )
                }
            }
        }
    }

    fun refreshLatest() {
        refresh(preferredFilePath = null)
    }

    fun enableSulog() {
        val preferredFilePath = _uiState.value.selectedFilePath
        viewModelScope.launch(Dispatchers.IO) {
            _uiState.update { it.copy(isLoading = true, errorMessage = null) }
            try {
                if (repo.setSulogEnabled(true)) repo.execKsudFeatureSave()
            } catch (cancelled: kotlinx.coroutines.CancellationException) {
                throw cancelled
            } catch (error: Exception) {
                com.maplesu.core.ui.component.OperationErrors.report("设置 · SU日志",
                    dev.maplesu.manager.runtime.ultra.UltraSdkLogging.redact(error.toString()))
            }
            refresh(preferredFilePath)
        }
    }

    fun cleanFile() {
        val currentState = _uiState.value
        val path = currentState.selectedFilePath ?: return
        val cleanAction = resolveSulogFileCleanAction(currentState.files, path)
        viewModelScope.launch(Dispatchers.IO) {
            when (cleanAction) {
                SulogFileCleanAction.Clear -> cleanSulogFile(path)
                SulogFileCleanAction.Delete -> deleteSulogFile(path)
            }
            refresh(path)
        }
    }

    fun setSearchText(searchText: String) {
        searchTextFlow.value = searchText
        _uiState.update { currentState ->
            currentState.copy(
                searchText = searchText,
            )
        }
    }

    fun toggleFilter(filter: SulogEventFilter) {
        _uiState.update { currentState ->
            val selectedFilters = currentState.selectedFilters.toMutableSet().apply {
                if (!add(filter)) remove(filter)
            }.toSet()
            selectedFiltersFlow.value = selectedFilters
            repo.suLogFilters = selectedFilters.map { it.name }.toSet()
            currentState.copy(
                selectedFilters = selectedFilters,
            )
        }
    }
}
