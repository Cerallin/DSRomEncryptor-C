#include "blowfish.h"
#include "span_utils.h"

bool blowfish_init(blowfish_t *bf, const uint8_t *key_table, size_t key_table_len)
{
    if (key_table_len < BLOWFISH_KEY_TABLE_LENGTH)
        return false;

    for (int i = 0; i < BLOWFISH_P_TABLE_ENTRY_COUNT; i++)
        bf->p_table[i] = read_u32_le(key_table, (size_t)i * 4);

    for (int s = 0; s < BLOWFISH_S_BOX_COUNT; s++) {
        size_t base_offset = 0x48 + (size_t)s * 0x400;
        for (int i = 0; i < BLOWFISH_S_BOX_ENTRY_COUNT; i++)
            bf->s_boxes[s][i] = read_u32_le(key_table, base_offset + (size_t)i * 4);
    }

    return true;
}

uint64_t blowfish_encrypt_u64(const blowfish_t *bf, uint64_t val)
{
    uint32_t y = (uint32_t)(val & 0xFFFFFFFFUL);
    uint32_t x = (uint32_t)(val >> 32);

    for (int i = 0; i < 16; i++) {
        uint32_t z = bf->p_table[i] ^ x;
        uint32_t a = bf->s_boxes[0][(z >> 24) & 0xFF];
        uint32_t b = bf->s_boxes[1][(z >> 16) & 0xFF];
        uint32_t c = bf->s_boxes[2][(z >>  8) & 0xFF];
        uint32_t d = bf->s_boxes[3][ z        & 0xFF];
        x = (d + (c ^ (b + a))) ^ y;
        y = z;
    }

    return (x ^ bf->p_table[16]) | ((uint64_t)(y ^ bf->p_table[17]) << 32);
}

uint64_t blowfish_decrypt_u64(const blowfish_t *bf, uint64_t val)
{
    uint32_t y = (uint32_t)(val & 0xFFFFFFFFUL);
    uint32_t x = (uint32_t)(val >> 32);

    for (int i = 17; i >= 2; i--) {
        uint32_t z = bf->p_table[i] ^ x;
        uint32_t a = bf->s_boxes[0][(z >> 24) & 0xFF];
        uint32_t b = bf->s_boxes[1][(z >> 16) & 0xFF];
        uint32_t c = bf->s_boxes[2][(z >>  8) & 0xFF];
        uint32_t d = bf->s_boxes[3][ z        & 0xFF];
        x = (d + (c ^ (b + a))) ^ y;
        y = z;
    }

    return (x ^ bf->p_table[1]) | ((uint64_t)(y ^ bf->p_table[0]) << 32);
}

bool blowfish_encrypt(const blowfish_t *bf, const uint8_t *src, uint8_t *dst, size_t len)
{
    if ((len & 7) != 0)
        return false;

    for (size_t i = 0; i < len; i += BLOWFISH_BLOCK_LENGTH) {
        uint64_t val = blowfish_encrypt_u64(bf, read_u64_le(src, i));
        write_u64_le(dst, i, val);
    }
    return true;
}

bool blowfish_decrypt(const blowfish_t *bf, const uint8_t *src, uint8_t *dst, size_t len)
{
    if ((len & 7) != 0)
        return false;

    for (size_t i = 0; i < len; i += BLOWFISH_BLOCK_LENGTH) {
        uint64_t val = blowfish_decrypt_u64(bf, read_u64_le(src, i));
        write_u64_le(dst, i, val);
    }
    return true;
}

bool blowfish_encrypt_inplace(const blowfish_t *bf, uint8_t *data, size_t len)
{
    return blowfish_encrypt(bf, data, data, len);
}

bool blowfish_decrypt_inplace(const blowfish_t *bf, uint8_t *data, size_t len)
{
    return blowfish_decrypt(bf, data, data, len);
}
