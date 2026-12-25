#pragma once
namespace maplesu::payload::webui {
long long acquire_root();
long long acquire_legacy_root(const char* credential);
long long acquire_module_credential(char (&credential)[49]);
}
