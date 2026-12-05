/*
 * This file is part of the TrinityCore Project. See AUTHORS file for Copyright information
 * Licensed under the GNU General Public License, version 2 or later.
 */
#include "tc_catch2.h"
#include "DB2FileLoader.h"
#include "DB2Meta.h"
#include <array>
#include <cstring>
#include <limits>
#include <memory>
#include <string>
#include <vector>

// Synthetic WDC5 headers only. Never read an installed WoW client or account data.
namespace
{
class MemoryWdc5Source final : public DB2FileSource
{
public:
    explicit MemoryWdc5Source(uint32 declaredColumnMetaSize, bool includeRecord = false)
    {
        DB2Header header{};
        header.Signature = 0x35434457; // WDC5 little-endian
        header.Version = 5;
        header.FieldCount = 1;
        header.TotalFieldCount = 1;
        header.ColumnMetaSize = declaredColumnMetaSize;
        header.IndexField = 0;
        header.LayoutHash = 0x71240717;
        header.RecordCount = includeRecord ? 1 : 0;
        header.RecordSize = includeRecord ? sizeof(uint32) : 0;
        header.SectionCount = includeRecord ? 1 : 0;
        header.MinId = includeRecord ? 42 : 0;
        header.MaxId = includeRecord ? 42 : 0;
        // WDC5 header, optional section, four-byte field entry,
        // 24-byte uncompressed column-metadata entry, optional inline-ID row.
        std::size_t sectionSize = includeRecord ? sizeof(DB2SectionHeader) : 0;
        std::size_t rowOffset = sizeof(DB2Header) + sectionSize + 4 + 24;
        _bytes.resize(rowOffset + (includeRecord ? sizeof(uint32) : 0));
        std::memcpy(_bytes.data(), &header, sizeof(header));
        if (includeRecord)
        {
            DB2SectionHeader section{};
            section.FileOffset = uint32(rowOffset);
            section.RecordCount = 1;
            std::memcpy(_bytes.data() + sizeof(DB2Header), &section, sizeof(section));
            uint32 recordId = 42;
            std::memcpy(_bytes.data() + rowOffset, &recordId, sizeof(recordId));
        }
    }

    bool IsOpen() const override { return true; }
    bool Read(void* buffer, std::size_t count) override
    {
        if (count > _bytes.size() - _position)
            return false;
        if (count)
            std::memcpy(buffer, _bytes.data() + _position, count);
        _position += count;
        return true;
    }
    int64 GetPosition() const override { return int64(_position); }
    bool SetPosition(int64 position) override
    {
        if (position < 0 || uint64(position) > _bytes.size())
            return false;
        _position = std::size_t(position);
        return true;
    }
    int64 GetFileSize() const override { return int64(_bytes.size()); }
    char const* GetFileName() const override { return "synthetic-71240-wdc5.db2"; }
    DB2EncryptedSectionHandling HandleEncryptedSection(DB2SectionHeader const&) const override
    {
        return DB2EncryptedSectionHandling::Skip;
    }

private:
    std::vector<uint8> _bytes;
    std::size_t _position = 0;
};
}

TEST_CASE("WDC5 valid 24-byte column metadata entry loads", "[DB2][71240][WDC5]")
{
    MemoryWdc5Source source(24);
    DB2FileLoader loader;
    REQUIRE_NOTHROW(loader.LoadHeaders(&source, nullptr));
    REQUIRE(loader.GetHeader().TotalFieldCount == 1);
    REQUIRE(loader.GetHeader().ColumnMetaSize == 24);
}

TEST_CASE("WDC5 invalid column metadata sizes are rejected before reading", "[DB2][71240][WDC5]")
{
    for (uint32 declaredSize : std::array<uint32, 3>{ 23u, 25u, std::numeric_limits<uint32>::max() })
    {
        MemoryWdc5Source source(declaredSize);
        DB2FileLoader loader;
        bool rejectedForMismatch = false;
        try
        {
            loader.LoadHeaders(&source, nullptr);
        }
        catch (DB2FileLoadException const& e)
        {
            rejectedForMismatch = std::string(e.what()).find("column metadata size") != std::string::npos;
        }
        REQUIRE(rejectedForMismatch);
    }
}

TEST_CASE("WDC5 synthetic inline-ID record decodes through the real native loader", "[DB2][71240][WDC5]")
{
    // One unsigned 32-bit inline ID. The layout hash is synthetic;
    // this tests the actual production loader, not any original Blizzard DB2.
    DB2MetaField metaFields[] = { { FT_INT, 1, false } };
    DB2Meta metadata{ 9999, 0, -1, 1, 1, 0x71240717, metaFields };
    DB2FieldMeta fields[] = { { false, FT_INT, "ID" } };
    DB2FileLoadInfo loadInfo(fields, 1, &metadata);
    MemoryWdc5Source source(24, true);
    DB2FileLoader loader;

    REQUIRE_NOTHROW(loader.Load(&source, &loadInfo));
    REQUIRE(loader.GetRecordCount() == 1);
    DB2Record record = loader.GetRecord(0);
    REQUIRE(bool(record));
    REQUIRE(record.GetId() == 42);
    REQUIRE(record.GetUInt32(0, 0) == 42);

    uint32 indexSize = 0;
    char** rawIndex = nullptr;
    std::unique_ptr<char[]> materialized(loader.AutoProduceData(indexSize, rawIndex));
    std::unique_ptr<char*[]> index(rawIndex);
    REQUIRE(indexSize == 43);
    REQUIRE(index[42] != nullptr);
    uint32 materializedId = 0;
    std::memcpy(&materializedId, index[42], sizeof(materializedId));
    REQUIRE(materializedId == 42);
}
