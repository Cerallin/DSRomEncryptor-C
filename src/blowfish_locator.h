#ifndef BLOWFISH_LOCATOR_H
#define BLOWFISH_LOCATOR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/**
 * Try to load the NTR (DS) blowfish key table.
 * Looks for "ntrBlowfish.bin" or "biosnds7.rom" next to the executable.
 *
 * @param out_data  Output buffer (at least BLOWFISH_KEY_TABLE_LENGTH bytes).
 * @return true on success.
 */
bool blowfish_locator_get_ntr(uint8_t *out_data);

/**
 * Try to load the TWL (DSi) blowfish key table.
 * Looks for "twlBlowfish.bin" or "biosdsi7.rom" next to the executable.
 *
 * @param out_data  Output buffer (at least BLOWFISH_KEY_TABLE_LENGTH bytes).
 * @return true on success.
 */
bool blowfish_locator_get_twl(uint8_t *out_data);

/**
 * Try to load the TWL dev blowfish key table.
 * Looks for "twlDevBlowfish.bin" next to the executable.
 *
 * @param out_data    Output buffer.
 * @param out_len     On success, the number of bytes loaded.
 * @return true on success.
 */
bool blowfish_locator_get_twl_dev(uint8_t *out_data, size_t *out_len);

#endif /* BLOWFISH_LOCATOR_H */
