#pragma once

// Pure C++17 pinned offline path deduplication (platform-agnostic, zero OS deps).

#include <algorithm>
#include <cwctype>
#include <cctype>
#include <string>
#include <vector>

namespace synccrest::core {

namespace detail_pin {

inline std::wstring NormalizePathW(std::wstring p) {
    while (!p.empty() && std::iswspace(p.front())) p.erase(p.begin());
    while (!p.empty() && std::iswspace(p.back())) p.pop_back();
    for (wchar_t &ch : p) {
        if (ch == L'/') ch = L'\\';
    }
    while (p.size() > 3 && p.back() == L'\\') p.pop_back();
    return p;
}

inline bool EqualInsensitiveW(const std::wstring &a, const std::wstring &b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        if (std::towlower(a[i]) != std::towlower(b[i])) return false;
    }
    return true;
}

inline bool IsPathUnderParentW(const std::wstring &child, const std::wstring &parent) {
    if (parent.empty() || child.size() < parent.size()) return false;
    for (size_t i = 0; i < parent.size(); ++i) {
        if (std::towlower(child[i]) != std::towlower(parent[i])) return false;
    }
    if (child.size() == parent.size()) return true;
    if (parent.back() == L'\\') return true;
    return child[parent.size()] == L'\\';
}

inline std::string NormalizePathU8(std::string p) {
    while (!p.empty() && std::isspace(static_cast<unsigned char>(p.front()))) p.erase(p.begin());
    while (!p.empty() && std::isspace(static_cast<unsigned char>(p.back()))) p.pop_back();
    for (char &ch : p) {
        if (ch == '/') ch = '\\';
    }
    while (p.size() > 3 && p.back() == '\\') p.pop_back();
    return p;
}

inline bool EqualInsensitiveU8(const std::string &a, const std::string &b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(a[i])) !=
            std::tolower(static_cast<unsigned char>(b[i]))) {
            return false;
        }
    }
    return true;
}

inline bool IsPathUnderParentU8(const std::string &child, const std::string &parent) {
    if (parent.empty() || child.size() < parent.size()) return false;
    for (size_t i = 0; i < parent.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(child[i])) !=
            std::tolower(static_cast<unsigned char>(parent[i]))) {
            return false;
        }
    }
    if (child.size() == parent.size()) return true;
    if (parent.back() == '\\') return true;
    return child[parent.size()] == '\\';
}

}  // namespace detail_pin

inline std::vector<std::wstring> DeduplicatePinnedPaths(const std::vector<std::wstring> &paths) {
    std::vector<std::wstring> unique;
    unique.reserve(paths.size());
    for (const auto &raw : paths) {
        std::wstring norm = detail_pin::NormalizePathW(raw);
        if (norm.empty()) continue;
        bool dup = false;
        for (const auto &existing : unique) {
            if (detail_pin::EqualInsensitiveW(existing, norm)) {
                dup = true;
                break;
            }
        }
        if (!dup) {
            unique.push_back(std::move(norm));
        }
    }

    std::stable_sort(unique.begin(), unique.end(),
                     [](const std::wstring &a, const std::wstring &b) {
                         return a.size() < b.size();
                     });

    std::vector<std::wstring> out;
    out.reserve(unique.size());
    for (const auto &candidate : unique) {
        bool covered = false;
        for (const auto &kept : out) {
            if (detail_pin::IsPathUnderParentW(candidate, kept)) {
                covered = true;
                break;
            }
        }
        if (!covered) {
            out.push_back(candidate);
        }
    }
    return out;
}

inline std::vector<std::string> DeduplicatePinnedPathsU8(const std::vector<std::string> &paths) {
    std::vector<std::string> unique;
    unique.reserve(paths.size());
    for (const auto &raw : paths) {
        std::string norm = detail_pin::NormalizePathU8(raw);
        if (norm.empty()) continue;
        bool dup = false;
        for (const auto &existing : unique) {
            if (detail_pin::EqualInsensitiveU8(existing, norm)) {
                dup = true;
                break;
            }
        }
        if (!dup) {
            unique.push_back(std::move(norm));
        }
    }

    std::stable_sort(unique.begin(), unique.end(),
                     [](const std::string &a, const std::string &b) {
                         return a.size() < b.size();
                     });

    std::vector<std::string> out;
    out.reserve(unique.size());
    for (const auto &candidate : unique) {
        bool covered = false;
        for (const auto &kept : out) {
            if (detail_pin::IsPathUnderParentU8(candidate, kept)) {
                covered = true;
                break;
            }
        }
        if (!covered) {
            out.push_back(candidate);
        }
    }
    return out;
}

}  // namespace synccrest::core
