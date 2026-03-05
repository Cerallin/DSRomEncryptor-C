#include "blowfish_locator.h"
#include "blowfish.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <unistd.h>
#include <libgen.h>

#define NTR_BLOWFISH_NAME      "ntrBlowfish.bin"
#define TWL_BLOWFISH_NAME      "twlBlowfish.bin"
#define TWL_DEV_BLOWFISH_NAME  "twlDevBlowfish.bin"
#define BIOS_NDS_7_NAME        "biosnds7.rom"
#define BIOS_DSI_7_NAME        "BIOSDSI7.ROM"
#define BIOS_NDS_7_LENGTH      0x4000
#define BIOS_NDS_7_BF_OFFSET   0x30
#define BIOS_DSI_7_LENGTH      0x10000
#define BIOS_DSI_7_BF_OFFSET   0xC6D0

/**
 * Get the directory containing the current executable.
 * Returns a malloc'd string; caller must free.
 */
static char *get_exe_directory(void)
{
    char exe_path[PATH_MAX];
    ssize_t len = readlink("/proc/self/exe", exe_path, sizeof(exe_path) - 1);
    if (len < 0)
        return NULL;
    exe_path[len] = '\0';

    char *dir = dirname(exe_path);
    return strdup(dir);
}

/**
 * Build a full path: dir/filename. Returns malloc'd string; caller must free.
 */
static char *build_path(const char *dir, const char *filename)
{
    size_t dir_len = strlen(dir);
    size_t name_len = strlen(filename);
    char *path = malloc(dir_len + 1 + name_len + 1);
    if (!path) return NULL;
    memcpy(path, dir, dir_len);
    path[dir_len] = '/';
    memcpy(path + dir_len + 1, filename, name_len + 1);
    return path;
}

/**
 * Read a file into memory. Returns malloc'd buffer; caller must free.
 * Sets *out_len to the size read. Returns NULL on failure.
 */
static uint8_t *read_file(const char *path, size_t *out_len)
{
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;

    fseek(f, 0, SEEK_END);
    long fsize = ftell(f);
    if (fsize < 0) { fclose(f); return NULL; }
    fseek(f, 0, SEEK_SET);

    uint8_t *buf = malloc((size_t)fsize);
    if (!buf) { fclose(f); return NULL; }

    if (fread(buf, 1, (size_t)fsize, f) != (size_t)fsize) {
        free(buf);
        fclose(f);
        return NULL;
    }

    fclose(f);
    *out_len = (size_t)fsize;
    return buf;
}

/**
 * Try to load a file from the application directory.
 */
static uint8_t *load_from_app_dir(const char *filename, size_t *out_len)
{
    char *dir = get_exe_directory();
    if (!dir) return NULL;

    char *path = build_path(dir, filename);
    free(dir);
    if (!path) return NULL;

    uint8_t *data = read_file(path, out_len);
    free(path);
    return data;
}

bool blowfish_locator_get_ntr(uint8_t *out_data)
{
    /* Try direct blowfish file */
    size_t len = 0;
    uint8_t *data = load_from_app_dir(NTR_BLOWFISH_NAME, &len);
    if (data && len == BLOWFISH_KEY_TABLE_LENGTH) {
        memcpy(out_data, data, BLOWFISH_KEY_TABLE_LENGTH);
        free(data);
        return true;
    }
    free(data);

    /* Try DS arm7 bios dump */
    data = load_from_app_dir(BIOS_NDS_7_NAME, &len);
    if (data && len == BIOS_NDS_7_LENGTH) {
        memcpy(out_data, data + BIOS_NDS_7_BF_OFFSET, BLOWFISH_KEY_TABLE_LENGTH);
        free(data);
        return true;
    }
    free(data);

    return false;
}

bool blowfish_locator_get_twl(uint8_t *out_data)
{
    /* Try direct blowfish file */
    size_t len = 0;
    uint8_t *data = load_from_app_dir(TWL_BLOWFISH_NAME, &len);
    if (data && len == BLOWFISH_KEY_TABLE_LENGTH) {
        memcpy(out_data, data, BLOWFISH_KEY_TABLE_LENGTH);
        free(data);
        return true;
    }
    free(data);

    /* Try DSi arm7 bios dump */
    data = load_from_app_dir(BIOS_DSI_7_NAME, &len);
    if (data && len == BIOS_DSI_7_LENGTH) {
        memcpy(out_data, data + BIOS_DSI_7_BF_OFFSET, BLOWFISH_KEY_TABLE_LENGTH);
        free(data);
        return true;
    }
    free(data);

    return false;
}

bool blowfish_locator_get_twl_dev(uint8_t *out_data, size_t *out_len)
{
    size_t len = 0;
    uint8_t *data = load_from_app_dir(TWL_DEV_BLOWFISH_NAME, &len);
    if (data) {
        memcpy(out_data, data, len);
        *out_len = len;
        free(data);
        return true;
    }
    return false;
}
