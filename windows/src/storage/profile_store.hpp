#pragma once
#include <filesystem>
#include <utility>
#include <string>
#include <vector>

namespace yl {
enum class ui_language { russian, english };
struct profile_entry {
    std::wstring name;
    std::string bundle;
    std::string country{};
};
struct profile_list {
    std::vector<profile_entry> items;
    int selected = -1;
    ui_language language = ui_language::russian;
    bool allow_lan = false;
};
class profile_store {
  public:
    static std::filesystem::path default_path();
    explicit profile_store(std::filesystem::path file = default_path()) : path(std::move(file)) {}
    profile_list load() const;
    void save(const profile_list &profiles) const;

  private:
    std::filesystem::path path;
};
} // namespace yl
