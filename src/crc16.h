#ifndef CRC16_H
#define CRC16_H

#include <stddef.h>
#include <stdint.h>

/**
 * Calculate the CRC-16 of the given data.
 * @param data   Pointer to the data.
 * @param len    Length of the data in bytes.
 * @return The calculated CRC-16.
 */
uint16_t crc16(const uint8_t *data, size_t len);

#endif /* CRC16_H */
