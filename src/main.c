#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "blowfish.h"
#include "blowfish_locator.h"
#include "crc16.h"
#include "key_transform.h"
#include "span_utils.h"

#define HEADING_TEXT "== DSRomEncryptor by Gericom =="

#define SECURE_AREA_ID 0x6A624F7972636E65ULL /* "encryObj" */
#define ROM_HEADER_GAME_CODE_OFFSET 0x0C
#define ROM_HEADER_UNIT_CODE_OFFSET 0x12
#define ROM_HEADER_SIZE_OFFSET 0x14
#define ROM_HEADER_TWL_FLAGS_OFFSET 0x1C
#define ROM_HEADER_ARM9_OFFSET_OFFSET 0x20
#define ROM_HEADER_SECURE_AREA_CRC_OFFSET 0x6C
#define ROM_HEADER_NTR_AREA_END_OFFSET 0x90
#define ROM_HEADER_TWL_AREA_START_OFFSET 0x92
#define ROM_HEADER_CRC_OFFSET 0x15E
#define ROM_NTR_BLOWFISH_P_TABLE_OFFSET 0x1600
#define ROM_NTR_BLOWFISH_S_BOXES_OFFSET 0x1C00
#define ROM_SECURE_AREA_START_OFFSET 0x4000
#define ROM_ENCRYPTED_SECURE_AREA_END_OFFSET 0x4800
#define ROM_SECURE_AREA_END_OFFSET 0x8000
#define ROM_TWL_BLOWFISH_P_TABLE_OFFSET 0x600
#define ROM_TWL_BLOWFISH_S_BOXES_OFFSET 0xC00
#define TWL_CHUNK_SHIFT 19
#define TWL_CHUNK_SIZE 0x80000
#define UNIT_CODE_TWL_FLAG 2
#define TWL_FLAGS_HAS_TWL_EXCLUSIVE_AREA_FLAG 1

typedef struct {
    bool use_dsi_dev_blowfish;
    const char *input_path;
    const char *output_path;
} command_line_options_t;

static void print_usage(const char *prog_name) {
    printf("%s\n\n", HEADING_TEXT);
    printf("Usage: %s [--dsidev] <input path> <output path>\n\n", prog_name);
    printf("  --dsidev       Use DSi dev blowfish.\n");
    printf("  <input path>   The path of the input nds file.\n");
    printf("  <output path>  The path of the output nds file.\n");
}

static bool parse_args(int argc, char **argv, command_line_options_t *opts) {
    opts->use_dsi_dev_blowfish = false;
    opts->input_path = NULL;
    opts->output_path = NULL;

    int positional = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--dsidev") == 0) {
            opts->use_dsi_dev_blowfish = true;
        } else if (argv[i][0] == '-' && argv[i][1] == '-') {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            return false;
        } else {
            if (positional == 0)
                opts->input_path = argv[i];
            else if (positional == 1)
                opts->output_path = argv[i];
            else {
                fprintf(stderr, "Too many arguments.\n");
                return false;
            }
            positional++;
        }
    }

    if (!opts->input_path || !opts->output_path) {
        return false;
    }

    return true;
}

static uint8_t *read_file_full(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f)
        return NULL;

    fseek(f, 0, SEEK_END);
    long fsize = ftell(f);
    if (fsize < 0) {
        fclose(f);
        return NULL;
    }
    fseek(f, 0, SEEK_SET);

    uint8_t *buf = malloc((size_t)fsize);
    if (!buf) {
        fclose(f);
        return NULL;
    }

    if (fread(buf, 1, (size_t)fsize, f) != (size_t)fsize) {
        free(buf);
        fclose(f);
        return NULL;
    }

    fclose(f);
    *out_len = (size_t)fsize;
    return buf;
}

static bool write_file_full(const char *path, const uint8_t *data, size_t len) {
    FILE *f = fopen(path, "wb");
    if (!f)
        return false;

    bool ok = fwrite(data, 1, len, f) == len;
    fclose(f);
    return ok;
}

static bool should_rom_have_twl_area(const uint8_t *rom_data) {
    return (rom_data[ROM_HEADER_UNIT_CODE_OFFSET] & UNIT_CODE_TWL_FLAG) != 0 &&
           (rom_data[ROM_HEADER_TWL_FLAGS_OFFSET] &
            TWL_FLAGS_HAS_TWL_EXCLUSIVE_AREA_FLAG) != 0;
}

static void insert_test_patterns(uint8_t *rom_data) {
    static const uint8_t pattern[] = {0xFF, 0x00, 0xFF, 0x00,
                                      0xAA, 0x55, 0xAA, 0x55};
    memcpy(rom_data + 0x3000, pattern, 8);

    for (int i = 8; i < 0x200; i++)
        rom_data[0x3000 + i] = (uint8_t)(i & 0xFF);

    for (int i = 0; i < 0x200; i++)
        rom_data[0x3200 + i] = (uint8_t)(0xFF - (i & 0xFF));

    memset(rom_data + 0x3400, 0x00, 0x200);
    memset(rom_data + 0x3600, 0xFF, 0x200);
    memset(rom_data + 0x3800, 0x0F, 0x200);
    memset(rom_data + 0x3A00, 0xF0, 0x200);
    memset(rom_data + 0x3C00, 0x55, 0x200);
    memset(rom_data + 0x3E00, 0xAA, 0x1FF);

    rom_data[0x3FFF] = 0;
}

static void run_options(const command_line_options_t *opts) {
    uint8_t ntr_blowfish[BLOWFISH_KEY_TABLE_LENGTH];
    if (!blowfish_locator_get_ntr(ntr_blowfish)) {
        fprintf(stderr, "Error: Could not load ntr blowfish key.\n");
        return;
    }

    size_t rom_len = 0;
    uint8_t *rom_data = read_file_full(opts->input_path, &rom_len);
    if (!rom_data) {
        fprintf(stderr, "Error: Could not read input file '%s'.\n",
                opts->input_path);
        return;
    }

    uint32_t game_code = read_u32_le(rom_data, ROM_HEADER_GAME_CODE_OFFSET);

    uint8_t ntr_table[BLOWFISH_KEY_TABLE_LENGTH];
    key_transform_table(game_code, 2, 8, ntr_blowfish, ntr_table);

    /* Copy NTR blowfish P-table and S-boxes into ROM */
    memcpy(rom_data + ROM_NTR_BLOWFISH_P_TABLE_OFFSET, ntr_table,
           BLOWFISH_KEY_TABLE_P_TABLE_LENGTH);
    memcpy(rom_data + ROM_NTR_BLOWFISH_S_BOXES_OFFSET,
           ntr_table + BLOWFISH_KEY_TABLE_P_TABLE_LENGTH,
           BLOWFISH_KEY_TABLE_S_BOXES_LENGTH);

    insert_test_patterns(rom_data);

    uint32_t arm9_offset = read_u32_le(rom_data, ROM_HEADER_ARM9_OFFSET_OFFSET);
    if (ROM_SECURE_AREA_END_OFFSET - arm9_offset > 0) {
        uint16_t secure_crc = crc16(rom_data + arm9_offset,
                                    ROM_SECURE_AREA_END_OFFSET - arm9_offset);

        if (read_u16_le(rom_data, ROM_HEADER_SECURE_AREA_CRC_OFFSET) !=
            secure_crc) {
            uint8_t secure_table[BLOWFISH_KEY_TABLE_LENGTH];
            key_transform_table(game_code, 3, 8, ntr_blowfish, secure_table);

            blowfish_t bf;
            blowfish_init(&bf, secure_table, BLOWFISH_KEY_TABLE_LENGTH);

            /* Encrypt secure area ID */
            uint64_t encrypted_sa_id =
                blowfish_encrypt_u64(&bf, SECURE_AREA_ID);
            blowfish_t ntr_bf;
            blowfish_init(&ntr_bf, ntr_table, BLOWFISH_KEY_TABLE_LENGTH);
            encrypted_sa_id = blowfish_encrypt_u64(&ntr_bf, encrypted_sa_id);
            write_u64_le(rom_data, ROM_SECURE_AREA_START_OFFSET,
                         encrypted_sa_id);

            /* Encrypt secure area */
            blowfish_encrypt_inplace(
                &bf, rom_data + ROM_SECURE_AREA_START_OFFSET + 8,
                ROM_ENCRYPTED_SECURE_AREA_END_OFFSET -
                    ROM_SECURE_AREA_START_OFFSET - 8);

            /* Update secure area CRC */
            secure_crc = crc16(rom_data + arm9_offset,
                               ROM_SECURE_AREA_END_OFFSET - arm9_offset);
            write_u16_le(rom_data, ROM_HEADER_SECURE_AREA_CRC_OFFSET,
                         secure_crc);
        }
    }

    /* TWL handling */
    do {
        if (!should_rom_have_twl_area(rom_data))
            break;

        uint32_t twl_area_start =
            (uint32_t)read_u16_le(rom_data, ROM_HEADER_TWL_AREA_START_OFFSET) *
            (uint32_t)TWL_CHUNK_SIZE;

        if (twl_area_start == 0) {
            /* Add TWL area to ROM */
            uint16_t twl_area_start_value =
                (uint16_t)((rom_len + (TWL_CHUNK_SIZE - 1)) >> TWL_CHUNK_SHIFT);
            twl_area_start =
                (uint32_t)twl_area_start_value * (uint32_t)TWL_CHUNK_SIZE;

            write_u16_le(rom_data, ROM_HEADER_NTR_AREA_END_OFFSET,
                         twl_area_start_value);
            write_u16_le(rom_data, ROM_HEADER_TWL_AREA_START_OFFSET,
                         twl_area_start_value);

            size_t new_len = twl_area_start + 0x8000;
            uint8_t *new_rom = realloc(rom_data, new_len);
            if (!new_rom) {
                fprintf(stderr, "Warning: Couldn't insert twl blowfish.\n");
                break;
            }
            /* Zero the new memory */
            memset(new_rom + rom_len, 0, new_len - rom_len);
            rom_data = new_rom;
            rom_len = new_len;
        }

        const uint8_t *twl_table_ptr;
        uint8_t twl_table_buf[BLOWFISH_KEY_TABLE_LENGTH];

        if (opts->use_dsi_dev_blowfish) {
            uint8_t twl_dev_buf[BLOWFISH_KEY_TABLE_LENGTH];
            size_t twl_dev_len = 0;
            if (!blowfish_locator_get_twl_dev(twl_dev_buf, &twl_dev_len)) {
                fprintf(stderr,
                        "Error: Could not load twl dev blowfish key.\n");
                break;
            }
            twl_table_ptr = twl_dev_buf;
            memcpy(twl_table_buf, twl_dev_buf, BLOWFISH_KEY_TABLE_LENGTH);
            twl_table_ptr = twl_table_buf;
        } else {
            uint8_t twl_blowfish[BLOWFISH_KEY_TABLE_LENGTH];
            if (!blowfish_locator_get_twl(twl_blowfish)) {
                fprintf(stderr, "Error: Could not load twl blowfish key.\n");
                break;
            }
            key_transform_table(game_code, 1, 8, twl_blowfish, twl_table_buf);
            twl_table_ptr = twl_table_buf;
        }

        memcpy(rom_data + twl_area_start + ROM_TWL_BLOWFISH_P_TABLE_OFFSET,
               twl_table_ptr, BLOWFISH_KEY_TABLE_P_TABLE_LENGTH);
        memcpy(rom_data + twl_area_start + ROM_TWL_BLOWFISH_S_BOXES_OFFSET,
               twl_table_ptr + BLOWFISH_KEY_TABLE_P_TABLE_LENGTH,
               BLOWFISH_KEY_TABLE_S_BOXES_LENGTH);
    } while (0);

    // Update ROM device capacity in header (0x14)
    // Capacity = 128KB << N, where N is stored at offset 0x14
    int romSize = rom_len;
    uint8_t deviceCapacity = 0;
    int capacity = 128 * 1024; // 128KB
    while (capacity < romSize && deviceCapacity < 0xFF) {
        capacity <<= 1;
        deviceCapacity++;
    }
    rom_data[ROM_HEADER_SIZE_OFFSET] = deviceCapacity;

    /* Fix header CRC */
    write_u16_le(rom_data, ROM_HEADER_CRC_OFFSET,
                 crc16(rom_data, ROM_HEADER_CRC_OFFSET));

    if (!write_file_full(opts->output_path, rom_data, rom_len)) {
        fprintf(stderr, "Error: Could not write output file '%s'.\n",
                opts->output_path);
    }

    free(rom_data);
}

int main(int argc, char **argv) {
    command_line_options_t opts;
    if (!parse_args(argc, argv, &opts)) {
        print_usage(argv[0]);
        return 1;
    }

    run_options(&opts);
    return 0;
}
