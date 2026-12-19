#pragma once
#include <string>

namespace boot_fixture {
void reset(const char* failure = "");
void event(const char* name);
bool root_held();
bool session_active();
bool fail_lock_close();
std::string events();
void context(const std::string& current);
std::string current_context();
std::string exec_context();
bool fails(const char* name);
}
