/*
 * This file is part of the TrinityCore Project. See AUTHORS file for Copyright information.
 * Licensed under the GNU General Public License, version 2 or later.
 *
 * Standalone native acceptance probe for seven public version-pinned integer DB2 tables.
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

using Row = std::vector<uint32>;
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
    throw std::runtime_error("table not allowlisted");
}

std::size_t ScalarWidth(DBCFormer type)
{
    switch (type)
    {
        case FT_BYTE: return 1;
        case FT_SHORT: return 2;
        case FT_INT: return 4;
        default: throw std::runtime_error("unsupported scalar width");
    }
}

uint32 ReadPhysicalScalar(DB2Record const& record, DB2MetaField const& meta, uint32 field, uint32 element)
{
    // Compare the actual on-disk/materialized bit patterns at the declared width.
    // Python independently checks the signed numeric range before encoding them.
    switch (meta.Type)
    {
        case FT_BYTE: return record.GetUInt8(field, element);
        case FT_SHORT: return record.GetUInt16(field, element);
        case FT_INT: return meta.IsSigned ? uint32(record.GetInt32(field, element)) : record.GetUInt32(field, element);
        default: throw std::runtime_error("unsupported scalar field");
    }
}

Rows ReadExpected(char const* path, std::size_t fields)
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
            uint64 x = 0;
            Require(bool(in >> x) && x <= std::numeric_limits<uint32>::max(), "bad reference word");
            value = uint32(x);
        }
        Require(rows.emplace(row[0], row).second, "duplicate reference ID");
    }
    std::string trailing;
    Require(!(in >> trailing), "extra reference words");
    return rows;
}
}

int main(int argc, char** argv)
try
{
    if (argc != 4)
        throw std::runtime_error("expected table, DB2 path, reference path");
    DB2Meta const& meta = SelectMeta(argv[1]);
    // The seven pinned integer-only tables have ID first in materialized data.
    // Expand real server metadata arrays to individual load-info columns.
    // The Python reference uses independently pinned DBD field order.
    Require(meta.FileFieldCount == meta.FieldCount, "external parent columns unsupported");
    std::vector<DB2FieldMeta> fields;
    if (!meta.HasIndexFieldInData())
        fields.push_back({false, FT_INT, "ID"});
    else
        Require(meta.IndexField == 0, "unsupported inline ID position");
    for (uint32 i = 0; i < meta.FieldCount; ++i)
    {
        ScalarWidth(meta.Fields[i].Type);
        Require(meta.Fields[i].ArraySize != 0, "empty metadata array");
        for (uint32 element = 0; element < meta.Fields[i].ArraySize; ++element)
            fields.push_back({meta.IsSignedField(i), meta.Fields[i].Type, "Scalar"});
    }
    DB2FileLoadInfo info(fields.data(), fields.size(), &meta);
    Rows expected = ReadExpected(argv[3], fields.size());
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
    Require(loader.GetRecordCount() <= expected.size(), "unexpected native record count");
    Require(loader.GetRecordCopyCount() <= expected.size(), "unexpected copy count");
    Require(loader.GetMaxId() <= 10000000, "native index exceeds test bound");

    std::size_t checked = 0;
    for (uint32 i = 0; i < loader.GetRecordCount(); ++i)
    {
        DB2Record record = loader.GetRecord(i);
        Require(bool(record), "unreadable native record (possibly encrypted)");
        auto found = expected.find(record.GetId());
        Require(found != expected.end(), "native record absent from reference");
        Row row;
        if (!meta.HasIndexFieldInData())
            row.push_back(record.GetId());
        for (uint32 field = 0; field < meta.FieldCount; ++field)
            for (uint32 element = 0; element < meta.Fields[field].ArraySize; ++element)
                row.push_back(ReadPhysicalScalar(record, meta.Fields[field], field, element));
        Require(row == found->second, "typed native field differs from CSV");
        checked += row.size();
    }

    uint32 indexSize = 0;
    char** rawIndex = nullptr;
    std::unique_ptr<char[]> materialized(loader.AutoProduceData(indexSize, rawIndex));
    std::unique_ptr<char*[]> index(rawIndex);
    Require(bool(materialized) && bool(index), "no materialized data");
    loader.AutoProduceRecordCopies(indexSize, rawIndex, materialized.get());
    std::size_t materializedRows = 0;
    for (uint32 id = 0; id < indexSize; ++id)
    {
        if (!index[id])
            continue;
        auto found = expected.find(id);
        Require(found != expected.end(), "extra materialized ID");
        Row row;
        std::size_t offset = 0;
        for (auto const& field : fields)
        {
            // Hosted x64 runner is little endian; copy exactly the packed width
            // rather than interpreting an unaligned mixed-width C++ struct.
            std::size_t width = ScalarWidth(field.Type);
            uint32 word = 0;
            std::memcpy(&word, index[id] + offset, width);
            row.push_back(word);
            offset += width;
        }
        Require(offset == packedWidth, "packed record traversal mismatch");
        Require(row == found->second, "materialized row differs from CSV");
        ++materializedRows;
    }
    Require(materializedRows == expected.size(), "missing materialized rows");
    std::cout << "R190_NATIVE_PUBLIC_WDC5_PASS table=" << argv[1]
        << " physical_records=" << loader.GetRecordCount()
        << " copy_records=" << loader.GetRecordCopyCount()
        << " materialized_records=" << materializedRows
        << " typed_physical_fields=" << checked
        << " materialized_fields=" << materializedRows * fields.size()
        << " packed_record_bytes=" << packedWidth << '\n';
    return 0;
}
catch (std::exception const& error)
{
    std::cerr << "Native public DB2 acceptance failed: " << error.what() << '\n';
    return 1;
}
