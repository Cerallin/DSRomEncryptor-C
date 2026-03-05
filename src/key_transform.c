#include "key_transform.h"
#include "blowfish.h"
#include "span_utils.h"
#include <string.h>

static void apply_key_code(uint8_t *key_code, int modulo, uint8_t *key_table)
{
    blowfish_t bf;
    blowfish_init(&bf, key_table, BLOWFISH_KEY_TABLE_LENGTH);

    /* Encrypt key_code[4..12] then key_code[0..8] */
    blowfish_encrypt_inplace(&bf, key_code + 4, 8);
    blowfish_encrypt_inplace(&bf, key_code, 8);

    /* XOR p-table entries with key code (read as big-endian) */
    for (int i = 0; i < BLOWFISH_P_TABLE_ENTRY_COUNT; i++) {
        uint32_t kc = read_u32_be(key_code, (size_t)(i * 4 % modulo));
        write_u32_le(key_table, (size_t)i * 4,
                     read_u32_le(key_table, (size_t)i * 4) ^ kc);
    }

    /* Re-encrypt the entire key table in 8-byte blocks */
    uint8_t scratch[8] = {0};
    for (size_t i = 0; i < BLOWFISH_KEY_TABLE_LENGTH; i += BLOWFISH_BLOCK_LENGTH) {
        blowfish_init(&bf, key_table, BLOWFISH_KEY_TABLE_LENGTH);
        blowfish_encrypt_inplace(&bf, scratch, 8);
        /* scratch[4..8] -> key_table[i..i+4], scratch[0..4] -> key_table[i+4..i+8] */
        memcpy(key_table + i,     scratch + 4, 4);
        memcpy(key_table + i + 4, scratch,     4);
    }
}

bool key_transform_table(uint32_t game_code, int level, int modulo,
                         const uint8_t *key_table, uint8_t *out_table)
{
    memcpy(out_table, key_table, BLOWFISH_KEY_TABLE_LENGTH);

    uint8_t key_code[12];
    write_u32_le(key_code, 0, game_code);
    write_u32_le(key_code, 4, game_code >> 1);
    write_u32_le(key_code, 8, game_code << 1);

    if (level >= 1)
        apply_key_code(key_code, modulo, out_table);
    if (level >= 2)
        apply_key_code(key_code, modulo, out_table);

    write_u32_le(key_code, 4, read_u32_le(key_code, 4) << 1);
    write_u32_le(key_code, 8, read_u32_le(key_code, 8) >> 1);

    if (level >= 3)
        apply_key_code(key_code, modulo, out_table);

    return true;
}
