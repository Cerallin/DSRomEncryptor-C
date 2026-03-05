#ifndef KEY_TRANSFORM_H
#define KEY_TRANSFORM_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

/**
 * Transform a blowfish key table based on game code, level and modulo.
 *
 * @param game_code  The game code.
 * @param level      The transform level (1, 2, or 3).
 * @param modulo     The modulo to use (typically 8).
 * @param key_table  Input key table (at least BLOWFISH_KEY_TABLE_LENGTH bytes).
 * @param out_table  Output buffer for the transformed table
 *                   (at least BLOWFISH_KEY_TABLE_LENGTH bytes).
 *                   Caller must allocate this buffer.
 * @return true on success.
 */
bool key_transform_table(uint32_t game_code, int level, int modulo,
                         const uint8_t *key_table, uint8_t *out_table);

#endif /* KEY_TRANSFORM_H */
