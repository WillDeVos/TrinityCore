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

// Synthetic WDC5 headers and data only. Never read an installed WoW client or account data.
namespace
{
class MemoryWdc5Source final : public DB2FileSource
{
public:
    explicit MemoryWdc5Source(uint32 declaredColumnMetaSize, bool includeRecord = false,
        uint32 compression = 0, uint32 additionalSize = 0, bool includeAdditionalPayload = false)
    {
        DB2Header header{};
        header.Signature = 0x35434457; // WDC5 little-endian
        header.Version = 5;
        header.FieldCount = 1;
        header.TotalFieldCount = 1;
        header.ColumnMetaSize = declaredColumnMetaSize;
        header.PalletDataSize = (compression == 3 || compression == 4) ? additionalSize : 0;
        header.CommonDataSize = compression == 2 ? additionalSize : 0;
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
        _bytes.resize(rowOffset + (includeRecord ? sizeof(uint32) : 0) +
            (includeAdditionalPayload ? additionalSize : 0));
        std::memcpy(_bytes.data(), &header, sizeof(header));
        // WDC5's packed 24-byte column descriptor: AdditionalDataSize at +4,
        // CompressionType at +8. These test constants are format fields, not opcodes.
        std::size_t columnOffset = sizeof(DB2Header) + sectionSize + 4;
        std::memcpy(_bytes.data() + columnOffset + 4, &additionalSize, sizeof(additionalSize));
        std::memcpy(_bytes.data() + columnOffset + 8, &compression, sizeof(compression));
        _additionalOffset = columnOffset + 24;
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

    struct NonLeadingCopyTag { };
    explicit MemoryWdc5Source(NonLeadingCopyTag)
    {
        DB2Header header{};
        header.Signature = 0x35434457;
        header.Version = 5;
        header.FieldCount = header.TotalFieldCount = 2;
        header.ColumnMetaSize = 48;
        header.IndexField = 1;
        header.LayoutHash = 0x71240718;
        header.RecordCount = 1;
        header.RecordSize = 8;
        header.SectionCount = 1;
        header.MinId = 42;
        header.MaxId = 43;
        std::size_t columnOffset = sizeof(DB2Header) + sizeof(DB2SectionHeader) + 8;
        std::size_t rowOffset = columnOffset + 48;
        _bytes.resize(rowOffset + 8 + sizeof(DB2RecordCopy));
        DB2SectionHeader section{};
        section.FileOffset = uint32(rowOffset);
        section.RecordCount = 1;
        section.CopyTableCount = 1;
        std::memcpy(_bytes.data(), &header, sizeof(header));
        std::memcpy(_bytes.data() + sizeof(header), &section, sizeof(section));
        uint16 physicalIdBitOffset = 32;
        std::memcpy(_bytes.data() + columnOffset + 24, &physicalIdBitOffset, sizeof(physicalIdBitOffset));
        _bytes[rowOffset] = 77;
        uint32 id = 42;
        std::memcpy(_bytes.data() + rowOffset + 4, &id, sizeof(id));
        DB2RecordCopy copy{43, 42};
        std::memcpy(_bytes.data() + rowOffset + 8, &copy, sizeof(copy));
        _additionalOffset = columnOffset + 48;
    }

    bool IsOpen() const override { return true; }
    bool Read(void* buffer, std::size_t count) override
    {
        if (count && _position >= _additionalOffset)
            ++_additionalReadAttempts;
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

    std::size_t GetAdditionalReadAttempts() const { return _additionalReadAttempts; }

private:
    std::vector<uint8> _bytes;
    std::size_t _position = 0;
    std::size_t _additionalOffset = 0;
    std::size_t _additionalReadAttempts = 0;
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

TEST_CASE("WDC5 compressed column additional data contains whole entries", "[DB2][WDC5]")
{
    // Common data entries are 8-byte ID/value pairs. Pallet and pallet-array
    // entries are 4-byte values. Valid lengths must continue to load.
    struct CompressionCase { uint32 Type; uint32 EntrySize; };
    for (CompressionCase const& c : std::array<CompressionCase, 3>{{ {2, 8}, {3, 4}, {4, 4} }})
    {
        INFO("Compression type " << c.Type);
        MemoryWdc5Source valid(24, false, c.Type, c.EntrySize, true);
        DB2FileLoader loader;
        REQUIRE_NOTHROW(loader.LoadHeaders(&valid, nullptr));
        REQUIRE(valid.GetAdditionalReadAttempts() == 1);
        REQUIRE(valid.GetPosition() == int64(valid.GetFileSize()));
    }
}

TEST_CASE("WDC5 rejects partial compressed column entries before reading", "[DB2][WDC5]")
{
    struct CompressionCase { uint32 Type; uint32 EntrySize; char const* Label; };
    for (CompressionCase const& c : std::array<CompressionCase, 3>{{ {2, 8, "common data"}, {3, 4, "pallet"}, {4, 4, "pallet array"} }})
    {
        INFO("Compression type " << c.Type);
        // No malformed payload is supplied: a preflight must refuse the
        // declared partial entry before issuing any additional-data read.
        MemoryWdc5Source invalid(24, false, c.Type, c.EntrySize + 1, false);
        DB2FileLoader loader;
        bool rejectedForMismatch = false;
        try
        {
            loader.LoadHeaders(&invalid, nullptr);
        }
        catch (DB2FileLoadException const& e)
        {
            std::string message(e.what());
            rejectedForMismatch = message.find(std::string("Invalid WDC5 ") + c.Label + " data size") != std::string::npos;
        }
        REQUIRE(rejectedForMismatch);
        REQUIRE(invalid.GetAdditionalReadAttempts() == 0);
    }
}

TEST_CASE("WDC5 regular copy writes ID at materialized rather than physical offset", "[DB2][WDC5]")
{
    DB2MetaField metaFields[] = { {FT_BYTE, 1, false}, {FT_INT, 1, false} };
    DB2Meta metadata{9999, 1, -1, 2, 2, 0x71240718, metaFields};
    DB2FieldMeta fields[] = { {false, FT_BYTE, "Value"}, {false, FT_INT, "ID"} };
    DB2FileLoadInfo info(fields, 2, &metadata);
    MemoryWdc5Source source(MemoryWdc5Source::NonLeadingCopyTag{});
    DB2FileLoader loader;
    REQUIRE_NOTHROW(loader.Load(&source, &info));
    REQUIRE(loader.GetRecordCopyCount() == 1);
    REQUIRE(metadata.GetIndexFieldOffset() == 1);
    uint32 size = 0;
    char** rawIndex = nullptr;
    std::unique_ptr<char[]> rows(loader.AutoProduceData(size, rawIndex));
    std::unique_ptr<char*[]> index(rawIndex);
    loader.AutoProduceRecordCopies(size, rawIndex, rows.get());
    REQUIRE(size == 44);
    REQUIRE(index[42] != nullptr);
    REQUIRE(index[43] != nullptr);
    uint32 id = 0;
    std::memcpy(&id, index[43] + 1, sizeof(id));
    REQUIRE(id == 43);
    REQUIRE(uint8(index[43][0]) == 77);
}
