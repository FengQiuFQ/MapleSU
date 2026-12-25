package dev.maplesu.manager.workmode.backend

/** Kernel write was acknowledged; a failed/unknown config save never undoes that fact. */
class KsuFeaturePersistenceFailure(detail: String, cause: Throwable? = null) : IllegalStateException(detail, cause)
