/*
 * This file is part of the TrinityCore Project. See AUTHORS file for Copyright information.
 * Licensed under the GNU General Public License, version 2 or later.
 *
 * Standalone native acceptance probe for public version-pinned integer and localized DB2 tables.
 * Uses production DB2FileLoader.cpp, DB2Meta.cpp, metadata and StringFormat.cpp.
 * No game process, executable analysis, auth key, SQL, or network in this program.
 */
#include "DB2FileLoader.h"
#include "DB2Metadata.h"
#include "Errors.h"
#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <limits>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

// The standalone test does not link the worldserver logging subsystem.
// Preserve fatal assertion behaviour instead of providing no-op stubs.
std::string GetDebugInfo() { return {}; }
namespace Trinity
{
[[noreturn]] void Assert(char const*, int, char const*, char const*, std::string) noexcept
{
    std::cerr << "Native loader assertion failed\n";
    std::abort();
}
[[noreturn]] void Assert(char const*, int, char const*, char const*, std::string, char const*, ...) noexcept
{
    std::cerr << "Native loader assertion failed\n";
    std::abort();
}
[[noreturn]] void Abort(char const*, int, char const*) noexcept { std::abort(); }
[[noreturn]] void Abort(char const*, int, char const*, char const*, ...) noexcept { std::abort(); }
}

namespace
{
constexpr std::size_t MaxFileSize = 16 * 1024 * 1024;

class PublicMemorySource final : public DB2FileSource
{
public:
    explicit PublicMemorySource(char const* path)
    {
        std::ifstream in(path, std::ios::binary | std::ios::ate);
        auto length = in.tellg();
        if (length < std::streamoff(sizeof(DB2Header)) || length > std::streamoff(MaxFileSize))
            throw std::runtime_error("invalid public file size");
        _bytes.resize(std::size_t(length));
        in.seekg(0);
        if (!in.read(reinterpret_cast<char*>(_bytes.data()), std::streamsize(length)))
            throw std::runtime_error("unable to read public DB2");
    }
    bool IsOpen() const override { return true; }
    bool Read(void* dst, std::size_t n) override
    {
        if (n > _bytes.size() - _pos)
            return false;
        if (n)
            std::memcpy(dst, _bytes.data() + _pos, n);
        _pos += n;
        return true;
    }
    int64 GetPosition() const override { return int64(_pos); }
    bool SetPosition(int64 pos) override
    {
        if (pos < 0 || uint64(pos) > _bytes.size())
            return false;
        _pos = std::size_t(pos);
        return true;
    }
    int64 GetFileSize() const override { return int64(_bytes.size()); }
    char const* GetFileName() const override { return "public-version-pinned.db2"; }
    DB2EncryptedSectionHandling HandleEncryptedSection(DB2SectionHeader const&) const override
    {
        // Never decrypt or zero-fill a protected section.
        return DB2EncryptedSectionHandling::Skip;
    }
private:
    std::vector<uint8> _bytes;
    std::size_t _pos = 0;
};

using Row = std::vector<std::string>;
using Rows = std::map<uint32, Row>;

void Require(bool condition, char const* message)
{
    if (!condition)
        throw std::runtime_error(message);
}

DB2Meta const& SelectMeta(std::string const& table)
{
    if (table == "GlobalCurve") return GlobalCurveMeta::Instance;
    if (table == "SpellDuration") return SpellDurationMeta::Instance;
    if (table == "TraitCurrency") return TraitCurrencyMeta::Instance;
    if (table == "TraitSystem") return TraitSystemMeta::Instance;
    if (table == "CharacterLoadout") return CharacterLoadoutMeta::Instance;
    if (table == "ChrRacesCreateScreenIcon") return ChrRacesCreateScreenIconMeta::Instance;
    if (table == "UiTextureAtlas") return UiTextureAtlasMeta::Instance;
    if (table == "SkillLineAbility") return SkillLineAbilityMeta::Instance;
    throw std::runtime_error("table not allowlisted");
}

std::size_t ScalarWidth(DBCFormer type)
{
    switch (type)
    {
        case FT_BYTE: return 1;
        case FT_SHORT: return 2;
        case FT_INT: return 4;
        case FT_STRING: return sizeof(LocalizedString);
        default: throw std::runtime_error("unsupported scalar width");
    }
}

std::string EncodeString(char const* value)
{
    std::string result = "s";
    constexpr char digits[] = "0123456789abcdef";
    if (value)
        for (; *value; ++value)
        {
            unsigned char ch = static_cast<unsigned char>(*value);
            result += digits[ch >> 4];
            result += digits[ch & 15];
        }
    return result;
}

std::string ReadPhysicalScalar(DB2Record const& record, DB2MetaField const& meta, uint32 field, uint32 element)
{
    // Compare the actual on-disk/materialized bit patterns at the declared width.
    // Python independently checks the signed numeric range before encoding them.
    switch (meta.Type)
    {
        case FT_BYTE: return std::to_string(record.GetUInt8(field, element));
        case FT_SHORT: return std::to_string(record.GetUInt16(field, element));
        case FT_INT: return std::to_string(meta.IsSigned ? uint32(record.GetInt32(field, element)) : record.GetUInt32(field, element));
        case FT_STRING: return EncodeString(record.GetString(field, element));
        default: throw std::runtime_error("unsupported scalar field");
    }
}

Rows ReadExpected(char const* path, std::size_t fields, std::size_t idIndex)
{
    std::ifstream in(path);
    std::size_t count = 0, width = 0;
    Require(bool(in >> count >> width) && width == fields && count > 0 && count <= 100000,
        "bad reference row header");
    Rows rows;
    for (std::size_t n = 0; n < count; ++n)
    {
        Row row(fields);
        for (auto& value : row)
        {
            Require(bool(in >> value) && value.size() <= 65536, "bad reference token");
        }
        std::size_t consumed = 0;
        uint64 id = std::stoull(row.at(idIndex), &consumed);
        Require(consumed == row[idIndex].size() && id <= std::numeric_limits<uint32>::max(), "bad reference ID");
        Require(rows.emplace(uint32(id), row).second, "duplicate reference ID");
    }
    std::string trailing;
    Require(!(in >> trailing), "extra reference words");
    return rows;
}
}

int main(int argc, char** argv)
try
{
    if (argc != 4 && argc != 5)
        throw std::runtime_error("expected table, DB2 path, reference path, optional readable-atlas scope");
    bool atlasReadableOnly = argc == 5 && std::string(argv[1]) == "UiTextureAtlas" &&
        std::string(argv[4]) == "--readable-atlas-only";
    bool skillReadableOnly = argc == 5 && std::string(argv[1]) == "SkillLineAbility" &&
        std::string(argv[4]) == "--readable-skill-only";
    Require(argc == 4 || atlasReadableOnly || skillReadableOnly, "unexpected scoped comparison");
    DB2Meta const& meta = SelectMeta(argv[1]);
    // Use real metadata order, including a non-leading inline ID and strings.
    // Expand real server metadata arrays to individual load-info columns.
    // The Python reference uses independently pinned DBD field order.
    Require(meta.FileFieldCount == meta.FieldCount, "external parent columns unsupported");
    std::vector<DB2FieldMeta> fields;
    std::size_t idIndex = 0;
    if (!meta.HasIndexFieldInData())
        fields.push_back({false, FT_INT, "ID"});
    for (uint32 i = 0; i < meta.FieldCount; ++i)
    {
        if (int32(i) == meta.IndexField)
        {
            Require(meta.Fields[i].Type == FT_INT && meta.Fields[i].ArraySize == 1, "unsupported ID type");
            idIndex = fields.size();
        }
        ScalarWidth(meta.Fields[i].Type);
        Require(meta.Fields[i].ArraySize != 0, "empty metadata array");
        for (uint32 element = 0; element < meta.Fields[i].ArraySize; ++element)
            fields.push_back({meta.IsSignedField(i), meta.Fields[i].Type, "Scalar"});
    }
    DB2FileLoadInfo info(fields.data(), fields.size(), &meta);
    Rows expected = ReadExpected(argv[3], fields.size(), idIndex);
    PublicMemorySource source(argv[2]);
    DB2FileLoader loader;
    loader.Load(&source, &info);
    Require(loader.GetLayoutHash() == meta.LayoutHash, "layout mismatch");
    Require(!(loader.GetHeader().Flags & 1), "unexpected sparse storage");
    std::size_t packedWidth = 0;
    for (auto const& field : fields)
        packedWidth += ScalarWidth(field.Type);
    Require(meta.GetRecordSize() == packedWidth, "materialized width mismatch");
    // Diagnostic only: a mismatch is still a failure. Never treat a skipped
    // encrypted section or a partial public CSV as complete acceptance.
    uint64 sectionRecords = 0, taggedRecords = 0;
    for (uint32 i = 0; i < loader.GetHeader().SectionCount; ++i)
    {
        DB2SectionHeader const& section = loader.GetSectionHeader(i);
        sectionRecords += section.RecordCount;
        if (section.TactId && section.TactId != DUMMY_KNOWN_TACT_ID)
            taggedRecords += section.RecordCount;
    }
    std::cout << "R192_NATIVE_RECORD_COUNTS table=" << argv[1]
        << " csv_rows=" << expected.size() << " header_records=" << loader.GetRecordCount()
        << " section_records=" << sectionRecords << " tagged_section_records=" << taggedRecords
        << " copy_records=" << loader.GetRecordCopyCount() << std::endl;
    if (atlasReadableOnly)
        Require(expected.size() == 2571 && loader.GetRecordCount() == 2573 &&
            sectionRecords == 2573 && taggedRecords == 2 && loader.GetRecordCopyCount() == 0,
            "atlas scoped counts differ from R192 evidence");
    else if (skillReadableOnly)
        Require(expected.size() == 18155 && loader.GetRecordCount() == 18173 &&
            sectionRecords == 18173 && taggedRecords == 33 && loader.GetRecordCopyCount() == 0,
            "skill scoped counts differ from R193 evidence");
    else
        Require(loader.GetRecordCount() <= expected.size(), "unexpected native record count");
    Require(loader.GetRecordCopyCount() <= expected.size(), "unexpected copy count");
    Require(loader.GetMaxId() <= 10000000, "native index exceeds test bound");

    std::size_t checked = 0, unreadable = 0;
    std::size_t rawMissing = 0, materializedMissing = 0, rawMatched = 0, materializedMatched = 0;
    std::vector<std::size_t> rawDifferences(fields.size()), materializedDifferences(fields.size());
    std::map<uint32, bool> physicalIds;
    for (uint32 i = 0; i < loader.GetRecordCount(); ++i)
    {
        DB2Record record = loader.GetRecord(i);
        if (!record)
        {
            Require(atlasReadableOnly || skillReadableOnly, "unreadable native record (possibly encrypted)");
            ++unreadable;
            continue;
        }
        Require(physicalIds.emplace(record.GetId(), true).second, "duplicate native physical ID");
        auto found = expected.find(record.GetId());
        if (found == expected.end())
        {
            Require(skillReadableOnly, "native record absent from reference");
            ++rawMissing;
            continue;
        }
        Row row;
        if (!meta.HasIndexFieldInData())
            row.push_back(std::to_string(record.GetId()));
        for (uint32 field = 0; field < meta.FieldCount; ++field)
            for (uint32 element = 0; element < meta.Fields[field].ArraySize; ++element)
                row.push_back(ReadPhysicalScalar(record, meta.Fields[field], field, element));
        if (row != found->second)
        {
            Require(skillReadableOnly, "typed native field differs from CSV");
            for (std::size_t j = 0; j < row.size(); ++j)
                rawDifferences[j] += row[j] != found->second[j];
        }
        else
        {
            ++rawMatched;
            checked += row.size();
        }
    }

    Require(unreadable == (atlasReadableOnly ? 2u : skillReadableOnly ? 33u : 0u),
        "unexpected unreadable count");
    uint32 indexSize = 0;
    char** rawIndex = nullptr;
    std::unique_ptr<char[]> materialized(loader.AutoProduceData(indexSize, rawIndex));
    std::unique_ptr<char*[]> index(rawIndex);
    Require(bool(materialized) && bool(index), "no materialized data");
    std::unique_ptr<char[]> strings;
    if (info.GetStringFieldCount(false))
    {
        Require((loader.GetHeader().Locale & 1u) != 0, "enUS string locale unavailable");
        strings.reset(loader.AutoProduceStrings(rawIndex, indexSize, LOCALE_enUS));
    }
    loader.AutoProduceRecordCopies(indexSize, rawIndex, materialized.get());
    std::size_t materializedRows = 0;
    for (uint32 id = 0; id < indexSize; ++id)
    {
        if (!index[id])
            continue;
        auto found = expected.find(id);
        if (found == expected.end())
        {
            Require(skillReadableOnly, "extra materialized ID");
            ++materializedMissing;
            ++materializedRows;
            continue;
        }
        Row row;
        std::size_t offset = 0;
        for (auto const& field : fields)
        {
            // Hosted x64 runner is little endian; copy exactly the packed width
            // rather than interpreting an unaligned mixed-width C++ struct.
            std::size_t width = ScalarWidth(field.Type);
            if (field.Type == FT_STRING)
            {
                char const* value = nullptr;
                std::memcpy(&value, index[id] + offset, sizeof(value));
                row.push_back(EncodeString(value));
            }
            else
            {
                uint32 word = 0;
                std::memcpy(&word, index[id] + offset, width);
                row.push_back(std::to_string(word));
            }
            offset += width;
        }
        Require(offset == packedWidth, "packed record traversal mismatch");
        if (row != found->second)
        {
            Require(skillReadableOnly, "materialized row differs from CSV");
            for (std::size_t j = 0; j < row.size(); ++j)
                materializedDifferences[j] += row[j] != found->second[j];
        }
        else
            ++materializedMatched;
        ++materializedRows;
    }
    if (skillReadableOnly)
    {
        std::cout << "R194_SKILL_RECONCILIATION native_readable=" << physicalIds.size()
            << " native_unreadable=" << unreadable
            << " raw_ids_missing_from_csv=" << rawMissing
            << " raw_exact_rows=" << rawMatched
            << " materialized_rows=" << materializedRows
            << " materialized_ids_missing_from_csv=" << materializedMissing
            << " materialized_exact_rows=" << materializedMatched
            << " csv_rows_not_in_native_readable=" << expected.size() - (physicalIds.size() - rawMissing)
            << std::endl;
        for (std::size_t j = 0; j < fields.size(); ++j)
            if (rawDifferences[j] || materializedDifferences[j])
                std::cout << "R194_SKILL_FIELD_DIFFERENCE column=" << j
                    << " raw_mismatches=" << rawDifferences[j]
                    << " materialized_mismatches=" << materializedDifferences[j] << std::endl;
        Require(physicalIds.size() == 18140 && rawMissing == 0 && rawMatched == 18140 &&
            materializedRows == 18140 && materializedMissing == 0 && materializedMatched == 18140,
            "skill readable-only field reconciliation failed");
    }
    else
        Require(materializedRows == expected.size(), "missing materialized rows");
    std::cout << (skillReadableOnly ? "R194_NATIVE_PUBLIC_SKILL_READABLE_ONLY table=" :
        atlasReadableOnly ? "R193_NATIVE_PUBLIC_WDC5_READABLE_ONLY table=" :
        "R190_NATIVE_PUBLIC_WDC5_PASS table=") << argv[1]
        << " physical_records=" << loader.GetRecordCount()
        << " copy_records=" << loader.GetRecordCopyCount()
        << " materialized_records=" << materializedRows
        << " typed_physical_fields=" << checked
        << " materialized_fields=" << materializedRows * fields.size()
        << " packed_record_bytes=" << packedWidth
        << " unreadable_records=" << unreadable << '\n';
    return 0;
}
catch (std::exception const& error)
{
    std::cerr << "Native public DB2 acceptance failed: " << error.what() << '\n';
    return 1;
}
