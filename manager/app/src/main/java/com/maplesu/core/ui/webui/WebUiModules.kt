package com.maplesu.core.ui.webui

import com.maplesu.core.data.model.Module
import com.maplesu.core.data.repository.ModuleRepository

internal suspend fun loadWebUiModules(repository: ModuleRepository): Result<List<Module>> {
    return repository.getModules()
}
