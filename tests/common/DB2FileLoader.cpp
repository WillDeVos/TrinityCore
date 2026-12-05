/*
 * This file is part of the TrinityCore Project. See AUTHORS file for Copyright information
 * Licensed under the GNU General Public License, version 2 or later.
 */
#include "tc_catch2.h"
#include "DB2FileLoader.h"
#include <array>
#include <cstring>
#include <limits>
#include <string>
#include <vector>

// Synthetic WDC5 headers only. Never read an installed WoW client or account data.
namespace
{
class MemoryWdc5Source final : public DB2FileSource
{
public:
    explicit MemoryWdc5Source(uint32 declaredColumnMetaSize)
    {
        DB2Header header{};
        header.Signature = 0x35434457; // WDC5 little-endian
        header.Version = 5;
        header.FieldCount = 1;
        header.TotalFieldCount = 1;
        header.ColumnMetaSize = declaredColumnMetaSize;
        // One four-byte field entry and one 24-byte column-meta payload.
        _bytes.resize(sizeof(DB2Header) + 4 + 24);
        std::memcpy(_bytes.data(), &header, sizeof(header));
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
