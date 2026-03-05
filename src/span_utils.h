#ifndef SPAN_UTILS_H
#define SPAN_UTILS_H

#include <stdint.h>
#include <stddef.h>

static inline uint16_t read_u16_le(const uint8_t *data, size_t offset)
{
    return (uint16_t)data[offset]
         | ((uint16_t)data[offset + 1] << 8);
}

static inline void write_u16_le(uint8_t *data, size_t offset, uint16_t val)
{
    data[offset]     = (uint8_t)(val & 0xFF);
    data[offset + 1] = (uint8_t)(val >> 8);
}

static inline uint32_t read_u32_le(const uint8_t *data, size_t offset)
{
    return (uint32_t)data[offset]
         | ((uint32_t)data[offset + 1] << 8)
         | ((uint32_t)data[offset + 2] << 16)
         | ((uint32_t)data[offset + 3] << 24);
}

static inline void write_u32_le(uint8_t *data, size_t offset, uint32_t val)
{
    data[offset]     = (uint8_t)(val & 0xFF);
    data[offset + 1] = (uint8_t)((val >> 8) & 0xFF);
    data[offset + 2] = (uint8_t)((val >> 16) & 0xFF);
    data[offset + 3] = (uint8_t)((val >> 24) & 0xFF);
}

static inline uint32_t read_u32_be(const uint8_t *data, size_t offset)
{
    return ((uint32_t)data[offset] << 24)
         | ((uint32_t)data[offset + 1] << 16)
         | ((uint32_t)data[offset + 2] << 8)
         |  (uint32_t)data[offset + 3];
}

static inline uint64_t read_u64_le(const uint8_t *data, size_t offset)
{
    return (uint64_t)read_u32_le(data, offset)
         | ((uint64_t)read_u32_le(data, offset + 4) << 32);
}

static inline void write_u64_le(uint8_t *data, size_t offset, uint64_t val)
{
    write_u32_le(data, offset,     (uint32_t)(val & 0xFFFFFFFFUL));
    write_u32_le(data, offset + 4, (uint32_t)(val >> 32));
}

#endif /* SPAN_UTILS_H */
