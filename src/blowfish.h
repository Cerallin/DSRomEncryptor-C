#ifndef BLOWFISH_H
#define BLOWFISH_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#define BLOWFISH_P_TABLE_ENTRY_COUNT   18
#define BLOWFISH_S_BOX_COUNT           4
#define BLOWFISH_S_BOX_ENTRY_COUNT     256
#define BLOWFISH_KEY_TABLE_P_TABLE_LENGTH \
    (BLOWFISH_P_TABLE_ENTRY_COUNT * sizeof(uint32_t))
#define BLOWFISH_KEY_TABLE_S_BOXES_LENGTH \
    (BLOWFISH_S_BOX_COUNT * BLOWFISH_S_BOX_ENTRY_COUNT * sizeof(uint32_t))
#define BLOWFISH_KEY_TABLE_LENGTH \
    (BLOWFISH_KEY_TABLE_P_TABLE_LENGTH + BLOWFISH_KEY_TABLE_S_BOXES_LENGTH)
#define BLOWFISH_BLOCK_LENGTH 8

typedef struct {
    uint32_t p_table[BLOWFISH_P_TABLE_ENTRY_COUNT];
    uint32_t s_boxes[BLOWFISH_S_BOX_COUNT][BLOWFISH_S_BOX_ENTRY_COUNT];
} blowfish_t;

/**
 * Initialize a blowfish context from a key table byte array.
 * @param bf           Output blowfish context.
 * @param key_table    Key table data (at least BLOWFISH_KEY_TABLE_LENGTH bytes).
 * @param key_table_len Length of key_table.
 * @return true on success, false if key_table is too small.
 */
bool blowfish_init(blowfish_t *bf, const uint8_t *key_table, size_t key_table_len);

/** Encrypt a single 64-bit value. */
uint64_t blowfish_encrypt_u64(const blowfish_t *bf, uint64_t val);

/** Decrypt a single 64-bit value. */
uint64_t blowfish_decrypt_u64(const blowfish_t *bf, uint64_t val);

/**
 * Encrypt data from src to dst. len must be a multiple of 8.
 * src and dst may overlap (or be the same buffer).
 */
bool blowfish_encrypt(const blowfish_t *bf, const uint8_t *src, uint8_t *dst, size_t len);

/**
 * Decrypt data from src to dst. len must be a multiple of 8.
 * src and dst may overlap (or be the same buffer).
 */
bool blowfish_decrypt(const blowfish_t *bf, const uint8_t *src, uint8_t *dst, size_t len);

/** Encrypt data in place. len must be a multiple of 8. */
bool blowfish_encrypt_inplace(const blowfish_t *bf, uint8_t *data, size_t len);

/** Decrypt data in place. len must be a multiple of 8. */
bool blowfish_decrypt_inplace(const blowfish_t *bf, uint8_t *data, size_t len);

#endif /* BLOWFISH_H */
