package dev.maplesu.manager.recovery

/** Repair CE/DE ownership after reinstalling Manager and retain actual command failures. */
internal fun managerDataVerificationScript(
    packageName: String,
    retainedUid: Int? = null,
    backupGeneration: Long = 0L,
): String {
    require(packageName.matches(Regex("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+")))
    val oldUid = retainedUid?.takeIf { it in 10000..99999 }
    return """
        DATA='/data/user/0/$packageName'
        DE='/data/user_de/0/$packageName'
        OLD='${oldUid ?: ""}'
        NEW=''
        PACKAGES=${'$'}(pm list packages -U --user 0 '$packageName' 2>/dev/null || true)
        LINE=${'$'}(printf '%s\n' "${'$'}PACKAGES" | tr -d '\r' | sed 's/[[:space:]]*${'$'}//' | grep -F 'package:$packageName uid:' | head -n 1)
        if [ -n "${'$'}LINE" ]; then
          CANDIDATE=${'$'}{LINE#*uid:}
          CANDIDATE=${'$'}{CANDIDATE%%,*}
          CANDIDATE=${'$'}{CANDIDATE%% *}
          case "${'$'}CANDIDATE" in
            ''|*[!0-9]*) ;;
            *)
              if [ "${'$'}CANDIDATE" -ge 10000 ] && [ "${'$'}CANDIDATE" -lt 100000 ]; then
                NEW=${'$'}CANDIDATE
              fi
              ;;
          esac
        fi
        [ -n "${'$'}NEW" ] || { echo MAPLESU_RESTORE_DATA_UID_UNAVAILABLE; exit 51; }
        if [ -n "${'$'}NEW" ]; then
          CHANGED=0
          for D in "${'$'}DATA" "${'$'}DE"; do
            [ -d "${'$'}D" ] && [ ! -L "${'$'}D" ] || continue
            OWNER=${'$'}(stat -L -c '%u' "${'$'}D" 2>/dev/null || true)
            NEED_CHOWN=0
            case "${'$'}OWNER" in
              ''|*[!0-9]*) ;;
              *)
                if [ "${'$'}OWNER" != "${'$'}NEW" ]; then
                  NEED_CHOWN=1
                fi
                ;;
            esac
            if [ -n "${'$'}OLD" ] && [ "${'$'}OLD" != "${'$'}NEW" ]; then
              NEED_CHOWN=1
            fi
            if [ "${'$'}NEED_CHOWN" = 1 ]; then
              am force-stop --user 0 '$packageName' >/dev/null 2>&1 || true
              chown -Rh "${'$'}NEW:${'$'}NEW" "${'$'}D" || {
                chown -R "${'$'}NEW" "${'$'}D" || exit
                chgrp -R "${'$'}NEW" "${'$'}D" || exit
              }
              for C in "${'$'}D/cache" "${'$'}D/code_cache"; do
                [ -d "${'$'}C" ] && [ ! -L "${'$'}C" ] || continue
                chgrp -Rh "${'$'}((NEW + 10000))" "${'$'}C" || chgrp -R "${'$'}((NEW + 10000))" "${'$'}C" || exit
              done
              restorecon -RF "${'$'}D" || restorecon -R "${'$'}D" || exit
              CHANGED=1
            fi
            OWNER=${'$'}(stat -L -c '%u' "${'$'}D") || exit
            [ "${'$'}OWNER" = "${'$'}NEW" ] || { echo MAPLESU_RESTORE_DATA_OWNER_MISMATCH; exit 52; }
          done
          if [ "${'$'}CHANGED" = 1 ]; then
            echo MAPLESU_RESTORE_UID_CHANGED
          fi
        fi
        echo MAPLESU_RESTORE_DATA_OK
    """.trimIndent()
}
