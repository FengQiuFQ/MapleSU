package dev.maplesu.manager.recovery

/** Repair CE/DE ownership after reinstalling Manager and retain actual command failures. */
internal fun managerDataVerificationScript(
    packageName: String,
    retainedUid: Int? = null,
    backupGeneration: Long = 0L,
): String {
    require(packageName.matches(Regex("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+")))
    val oldUid = retainedUid?.takeIf { it >= 10000 }
    return """
        OLD='${oldUid ?: ""}'
        USER_HINT=0
        if [ -n "${'$'}OLD" ]; then USER_HINT=${'$'}((OLD / 100000)); fi
        NEW=''
        PACKAGES=${'$'}(pm list packages -U --user "${'$'}USER_HINT" '$packageName' 2>/dev/null || cmd package list packages -U --user "${'$'}USER_HINT" '$packageName' 2>/dev/null || pm list packages -U --user 0 '$packageName' 2>/dev/null || true)
        LINE=${'$'}(printf '%s\n' "${'$'}PACKAGES" | tr -d '\r' | sed 's/[[:space:]]*${'$'}//' | grep -F 'package:$packageName uid:' | head -n 1)
        if [ -n "${'$'}LINE" ]; then
          CANDIDATE=${'$'}{LINE#*uid:}
          CANDIDATE=${'$'}{CANDIDATE%%,*}
          CANDIDATE=${'$'}{CANDIDATE%% *}
          case "${'$'}CANDIDATE" in
            ''|*[!0-9]*) ;;
            *)
              if [ "${'$'}CANDIDATE" -ge 10000 ]; then
                NEW=${'$'}CANDIDATE
              fi
              ;;
          esac
        fi
        if [ -n "${'$'}NEW" ]; then
          USER_ID=${'$'}((NEW / 100000))
          APP_ID=${'$'}((NEW % 100000))
          DATA="/data/user/${'$'}USER_ID/$packageName"
          MIRROR="/data_mirror/data_ce/null/${'$'}USER_ID/$packageName"
          if [ "${'$'}USER_ID" = 0 ]; then LEGACY_DATA='/data/data/$packageName'; else LEGACY_DATA=''; fi
          DE="/data/user_de/${'$'}USER_ID/$packageName"
          CHANGED=0
          STOPPED=0
          SEEN_INODES=' '
          for D in "${'$'}MIRROR" "${'$'}DATA" "${'$'}LEGACY_DATA" "${'$'}DE"; do
            [ -n "${'$'}D" ] && [ -d "${'$'}D" ] && [ ! -L "${'$'}D" ] || continue
            DEV_INO=${'$'}(stat -L -c '%d:%i' "${'$'}D" 2>/dev/null || true)
            if [ -n "${'$'}DEV_INO" ]; then
              case "${'$'}SEEN_INODES" in *" ${'$'}DEV_INO "*) continue ;; esac
              SEEN_INODES="${'$'}SEEN_INODES${'$'}DEV_INO "
            fi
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
              if [ "${'$'}STOPPED" = 0 ]; then
                am force-stop --user "${'$'}USER_ID" '$packageName' >/dev/null 2>&1 || true
                STOPPED=1
              fi
              chown -Rh "${'$'}NEW:${'$'}NEW" "${'$'}D" 2>/dev/null || {
                chown -R "${'$'}NEW" "${'$'}D" 2>/dev/null || true
                chgrp -R "${'$'}NEW" "${'$'}D" 2>/dev/null || true
              }
              if [ "${'$'}APP_ID" -ge 10000 ] && [ "${'$'}APP_ID" -le 19999 ]; then
                for C in "${'$'}D/cache" "${'$'}D/code_cache"; do
                  [ -d "${'$'}C" ] && [ ! -L "${'$'}C" ] || continue
                  chgrp -Rh "${'$'}((NEW + 10000))" "${'$'}C" 2>/dev/null || chgrp -R "${'$'}((NEW + 10000))" "${'$'}C" 2>/dev/null || true
                done
              fi
              restorecon -RF "${'$'}D" 2>/dev/null || restorecon -R "${'$'}D" 2>/dev/null || true
              CHANGED=1
            fi
          done
          if [ "${'$'}CHANGED" = 1 ]; then
            echo MAPLESU_RESTORE_UID_CHANGED
          fi
        fi
        echo MAPLESU_RESTORE_DATA_OK
    """.trimIndent()
}
