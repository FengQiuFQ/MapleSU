// SPDX-License-Identifier: GPL-3.0-only
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "install_records.h"
#include "manager_apk_identity.h"

static int fake_sha256(void *ctx, const void *data, size_t len, msu_rec_u8 out[32]) {
    (void)ctx;
    memset(out, 0, 32);
    for (size_t i = 0; i < len; ++i) out[i & 31] ^= ((const msu_rec_u8 *)data)[i];
    return 0;
}

static int fake_sha256_noctx(const void *data, size_t len, msu_rec_u8 out[32]) {
    return fake_sha256(NULL, data, len, out);
}

static void assert_eq(int actual, int expected, const char *msg) {
    if (actual != expected) {
        fprintf(stderr, "FAIL %s: expected %d, got %d\n", msg, expected, actual);
        exit(1);
    }
}

struct mem_apk {
    const msu_apk_u8 *bytes;
    size_t len;
};

static int mem_apk_read(void *ctx, msu_apk_u64 off, void *out, size_t count) {
    const struct mem_apk *m = ctx;
    if (off > m->len || count > m->len - (size_t)off) return -1;
    memcpy(out, m->bytes + (size_t)off, count);
    return 0;
}

static void put_u16(msu_apk_u8 *b, size_t *at, uint16_t v) {
    b[(*at)++] = (msu_apk_u8)(v & 0xffU);
    b[(*at)++] = (msu_apk_u8)((v >> 8) & 0xffU);
}
static void put_u32(msu_apk_u8 *b, size_t *at, uint32_t v) {
    b[(*at)++] = (msu_apk_u8)(v & 0xffU);
    b[(*at)++] = (msu_apk_u8)((v >> 8) & 0xffU);
    b[(*at)++] = (msu_apk_u8)((v >> 16) & 0xffU);
    b[(*at)++] = (msu_apk_u8)((v >> 24) & 0xffU);
}
static void put_u64(msu_apk_u8 *b, size_t *at, uint64_t v) {
    put_u32(b, at, (uint32_t)(v & 0xffffffffULL));
    put_u32(b, at, (uint32_t)(v >> 32));
}

static size_t build_signer_block(msu_apk_u8 *out, const msu_apk_u8 *cert, size_t cert_len, int scheme) {
    msu_apk_u8 signed_data[4096];
    size_t sd = 0;
    /* digests: 1 record (alg=0x0103, 4-byte digest) */
    put_u32(signed_data, &sd, 16);
    put_u32(signed_data, &sd, 12);
    put_u32(signed_data, &sd, 0x0103U);
    put_u32(signed_data, &sd, 4);
    put_u32(signed_data, &sd, 0xdeadbeefU);
    /* certificates */
    put_u32(signed_data, &sd, (uint32_t)(4 + cert_len));
    put_u32(signed_data, &sd, (uint32_t)cert_len);
    memcpy(signed_data + sd, cert, cert_len); sd += cert_len;
    if (scheme >= 3) {
        put_u32(signed_data, &sd, 28);
        put_u32(signed_data, &sd, 37);
    }
    if (scheme == 2) {
        /* additional attributes: 0xbeeff00d = 3 (v2+v3 stripping protection) */
        put_u32(signed_data, &sd, 12);
        put_u32(signed_data, &sd, 8);
        put_u32(signed_data, &sd, 0xbeeff00dU);
        put_u32(signed_data, &sd, 3U);
    } else {
        put_u32(signed_data, &sd, 0);
    }

    msu_apk_u8 signer[4608];
    size_t sg = 0;
    put_u32(signer, &sg, (uint32_t)sd);
    memcpy(signer + sg, signed_data, sd); sg += sd;
    if (scheme >= 3) {
        put_u32(signer, &sg, 28);
        put_u32(signer, &sg, 37);
    }
    /* signatures: 1 record */
    put_u32(signer, &sg, 16);
    put_u32(signer, &sg, 12);
    put_u32(signer, &sg, 0x0103U);
    put_u32(signer, &sg, 4);
    put_u32(signer, &sg, 0xcafebabeU);
    /* public key */
    put_u32(signer, &sg, 4);
    put_u32(signer, &sg, 0x12345678U);

    size_t p = 0;
    put_u32(out, &p, (uint32_t)(4 + sg));
    put_u32(out, &p, (uint32_t)sg);
    memcpy(out + p, signer, sg); p += sg;
    return p;
}

int main(void) {
    struct msu_record_workspace *ws = calloc(1, sizeof(*ws));
    if (!ws) return 2;

    char xml[16384];
    int n = snprintf(xml, sizeof(xml),
        "<?xml version='1.0' encoding='utf-8' standalone='yes' ?>\r\n"
        "<!-- OEM header comment -->\r\n"
        "<packages>\r\n"
        "  <package name=\"com.oem.\xE6\xB5\x8B\xE8\xAF\x95\" codePath=\"/system/app/OemTest\" userId=\"10050\" />\r\n"
        "  <package name=\"dev.maplesu.manager\" codePath=\"/data/app/~~abc==/dev.maplesu.manager-xyz==\" userId=\"10234\" it=\"19000000000\"");
    for (int i = 0; i < 80; ++i) {
        n += snprintf(xml + n, sizeof(xml) - (size_t)n, " oemAttr%d=\"val%d\"", i, i);
    }
    n += snprintf(xml + n, sizeof(xml) - (size_t)n,
        ">\r\n"
        "    some stray OEM text<![CDATA[cdata-payload]]><!-- inner comment -->\r\n"
        "    <sigs count=\"1\" schemeVersion=\"3\">\r\n"
        "      <oem-sig-meta vendor=\"xiaomi\">ignored</oem-sig-meta>\r\n"
        "      <cert index=\"0\" key=\"3082010a02820101\" />\r\n"
        "    </sigs>\r\n"
        "  </package>\r\n"
        "</packages>\r\n");

    const char *pkg_list =
        "\r\n"
        "com.oem.other 10050 0 /data/user/0/com.oem.other default:targetSdkVersion=34 none 0 1\r\n"
        "dev.maplesu.manager 10234 0 /data/user/0/dev.maplesu.manager default:targetSdkVersion=35 none 0 1\r\n"
        "\r\n";

    const char *per_user =
        "<?xml version='1.0' encoding='utf-8' standalone='yes' ?>\n"
        "<package-restrictions>\n"
        "  <pkg name=\"dev.maplesu.manager\" inst=\"true\" oemExtra=\"1\">text</pkg>\n"
        "</package-restrictions>\n";

    struct msu_record_bytes b_list = { (const msu_rec_u8 *)pkg_list, strlen(pkg_list) };
    struct msu_record_bytes b_xml = { (const msu_rec_u8 *)xml, (size_t)n };
    struct msu_record_bytes b_user = { (const msu_rec_u8 *)per_user, strlen(per_user) };
    struct msu_install_record out;

    int rc = msu_read_install_records(b_list, b_xml, b_user, 10234, "dev.maplesu.manager", ws, &out);
    assert_eq(rc, 0, "OEM 80+ attrs + CRLF + CDATA + vendor sigs subtag");
    if (strcmp(out.apk_path, "/data/app/~~abc==/dev.maplesu.manager-xyz==/base.apk") != 0) {
        fprintf(stderr, "FAIL unexpected apk_path: %s\n", out.apk_path);
        return 1;
    }

    rc = msu_read_install_records(b_list, b_xml, b_user, 10235, "dev.maplesu.manager", ws, &out);
    assert_eq(rc, -2, "UID mismatch rejected");

    const msu_rec_u8 cert_bytes[] = { 0x30, 0x82, 0x01, 0x0a, 0x02, 0x82, 0x01, 0x01 };
    struct msu_manager_apk_pin pin = {0}, verified = {0};
    pin.certificate_size = sizeof(cert_bytes);
    fake_sha256(NULL, cert_bytes, sizeof(cert_bytes), pin.certificate_sha256);
    rc = msu_read_install_signing(b_xml, "dev.maplesu.manager", ws, &pin, NULL, fake_sha256, &verified);
    assert_eq(rc, 0, "Signing check with vendor subtag inside <sigs>");

    msu_rec_u8 abx[4096];
    size_t p = 0;
    memcpy(abx + p, "ABX\0", 4); p += 4;
    abx[p++] = 0x10;
    abx[p++] = 0x29;
    abx[p++] = 0; abx[p++] = 3; memcpy(abx + p, "oem", 3); p += 3;
    abx[p++] = 0x32; abx[p++] = 0xff; abx[p++] = 0xff; abx[p++] = 0; abx[p++] = 8; memcpy(abx + p, "packages", 8); p += 8;
    abx[p++] = 0x32; abx[p++] = 0xff; abx[p++] = 0xff; abx[p++] = 0; abx[p++] = 7; memcpy(abx + p, "package", 7); p += 7;
    abx[p++] = 0x2f; abx[p++] = 0xff; abx[p++] = 0xff; abx[p++] = 0; abx[p++] = 4; memcpy(abx + p, "name", 4); p += 4;
    abx[p++] = 0; abx[p++] = 19; memcpy(abx + p, "dev.maplesu.manager", 19); p += 19;
    abx[p++] = 0x2f; abx[p++] = 0xff; abx[p++] = 0xff; abx[p++] = 0; abx[p++] = 8; memcpy(abx + p, "codePath", 8); p += 8;
    abx[p++] = 0; abx[p++] = 31; memcpy(abx + p, "/data/app/dev.maplesu.manager-1", 31); p += 31;
    abx[p++] = 0x6f; abx[p++] = 0xff; abx[p++] = 0xff; abx[p++] = 0; abx[p++] = 6; memcpy(abx + p, "userId", 6); p += 6;
    abx[p++] = 0; abx[p++] = 0; abx[p++] = (10234 >> 8) & 0xff; abx[p++] = 10234 & 0xff;
    for (int i = 0; i < 80; ++i) {
        char aname[16];
        int alen = snprintf(aname, sizeof(aname), "oem%d", i);
        abx[p++] = 0x6f; abx[p++] = 0xff; abx[p++] = 0xff; abx[p++] = 0; abx[p++] = (msu_rec_u8)alen;
        memcpy(abx + p, aname, (size_t)alen); p += (size_t)alen;
        abx[p++] = 0; abx[p++] = 0; abx[p++] = 0; abx[p++] = (msu_rec_u8)i;
    }
    abx[p++] = 0x24; abx[p++] = 0; abx[p++] = 5; memcpy(abx + p, "hello", 5); p += 5;
    abx[p++] = 0x33; abx[p++] = 0xff; abx[p++] = 0xff; abx[p++] = 0; abx[p++] = 7; memcpy(abx + p, "package", 7); p += 7;
    abx[p++] = 0x33; abx[p++] = 0xff; abx[p++] = 0xff; abx[p++] = 0; abx[p++] = 8; memcpy(abx + p, "packages", 8); p += 8;
    abx[p++] = 0x11;

    struct msu_record_bytes b_abx = { abx, p };
    struct msu_record_bytes b_no_user = { NULL, 0 };
    rc = msu_read_install_records(b_list, b_abx, b_no_user, 10234, "dev.maplesu.manager", ws, &out);
    assert_eq(rc, 0, "ABX 80+ OEM attrs + non-whitespace text + comment");

    /* Test ABX uninterned tags (0x22/0x23), 64-bit INT (0x8f), and non-target negative userId */
    msu_rec_u8 abx_uninterned[1024];
    size_t pu = 0;
    memcpy(abx_uninterned + pu, "ABX\0", 4); pu += 4;
    abx_uninterned[pu++] = 0x10;
    abx_uninterned[pu++] = 0x22; abx_uninterned[pu++] = 0; abx_uninterned[pu++] = 8; memcpy(abx_uninterned + pu, "packages", 8); pu += 8;
    /* Non-target package with negative userId="-1" */
    abx_uninterned[pu++] = 0x22; abx_uninterned[pu++] = 0; abx_uninterned[pu++] = 7; memcpy(abx_uninterned + pu, "package", 7); pu += 7;
    abx_uninterned[pu++] = 0x2f; abx_uninterned[pu++] = 0xff; abx_uninterned[pu++] = 0xff; abx_uninterned[pu++] = 0; abx_uninterned[pu++] = 4; memcpy(abx_uninterned + pu, "name", 4); pu += 4;
    abx_uninterned[pu++] = 0; abx_uninterned[pu++] = 13; memcpy(abx_uninterned + pu, "com.oem.ghost", 13); pu += 13;
    abx_uninterned[pu++] = 0x2f; abx_uninterned[pu++] = 0xff; abx_uninterned[pu++] = 0xff; abx_uninterned[pu++] = 0; abx_uninterned[pu++] = 6; memcpy(abx_uninterned + pu, "userId", 6); pu += 6;
    abx_uninterned[pu++] = 0; abx_uninterned[pu++] = 2; memcpy(abx_uninterned + pu, "-1", 2); pu += 2;
    abx_uninterned[pu++] = 0x23; abx_uninterned[pu++] = 0; abx_uninterned[pu++] = 7; memcpy(abx_uninterned + pu, "package", 7); pu += 7;
    /* Target package with 0x8f (64-bit int) userId */
    abx_uninterned[pu++] = 0x22; abx_uninterned[pu++] = 0; abx_uninterned[pu++] = 7; memcpy(abx_uninterned + pu, "package", 7); pu += 7;
    abx_uninterned[pu++] = 0x2f; abx_uninterned[pu++] = 0xff; abx_uninterned[pu++] = 0xff; abx_uninterned[pu++] = 0; abx_uninterned[pu++] = 4; memcpy(abx_uninterned + pu, "name", 4); pu += 4;
    abx_uninterned[pu++] = 0; abx_uninterned[pu++] = 19; memcpy(abx_uninterned + pu, "dev.maplesu.manager", 19); pu += 19;
    abx_uninterned[pu++] = 0x2f; abx_uninterned[pu++] = 0xff; abx_uninterned[pu++] = 0xff; abx_uninterned[pu++] = 0; abx_uninterned[pu++] = 8; memcpy(abx_uninterned + pu, "codePath", 8); pu += 8;
    abx_uninterned[pu++] = 0; abx_uninterned[pu++] = 31; memcpy(abx_uninterned + pu, "/data/app/dev.maplesu.manager-2", 31); pu += 31;
    abx_uninterned[pu++] = 0x8f; abx_uninterned[pu++] = 0xff; abx_uninterned[pu++] = 0xff; abx_uninterned[pu++] = 0; abx_uninterned[pu++] = 6; memcpy(abx_uninterned + pu, "userId", 6); pu += 6;
    abx_uninterned[pu++] = 0; abx_uninterned[pu++] = 0; abx_uninterned[pu++] = 0; abx_uninterned[pu++] = 0;
    abx_uninterned[pu++] = 0; abx_uninterned[pu++] = 0; abx_uninterned[pu++] = (10234 >> 8) & 0xff; abx_uninterned[pu++] = 10234 & 0xff;
    abx_uninterned[pu++] = 0x23; abx_uninterned[pu++] = 0; abx_uninterned[pu++] = 7; memcpy(abx_uninterned + pu, "package", 7); pu += 7;
    abx_uninterned[pu++] = 0x23; abx_uninterned[pu++] = 0; abx_uninterned[pu++] = 8; memcpy(abx_uninterned + pu, "packages", 8); pu += 8;
    abx_uninterned[pu++] = 0x11;
    struct msu_record_bytes b_abx_uninterned = { abx_uninterned, pu };
    rc = msu_read_install_records(b_list, b_abx_uninterned, b_no_user, 10234, "dev.maplesu.manager", ws, &out);
    assert_eq(rc, 0, "ABX 0x22/0x23 uninterned tags + 0x8f 64-bit userId + non-target userId=-1");

    /* Test ABX TYPE_BYTES_HEX (0x40) with >1024-byte RSA-4096 cert (1600 bytes) */
    msu_rec_u8 big_cert[1600];
    for (size_t i = 0; i < sizeof(big_cert); ++i) big_cert[i] = (msu_rec_u8)((i * 37U + 0x30U) & 0xffU);
    msu_rec_u8 abx_sig[4096];
    p = 0;
    memcpy(abx_sig + p, "ABX\0", 4); p += 4;
    abx_sig[p++] = 0x10;
    abx_sig[p++] = 0x32; abx_sig[p++] = 0xff; abx_sig[p++] = 0xff; abx_sig[p++] = 0; abx_sig[p++] = 8; memcpy(abx_sig + p, "packages", 8); p += 8;
    abx_sig[p++] = 0x32; abx_sig[p++] = 0xff; abx_sig[p++] = 0xff; abx_sig[p++] = 0; abx_sig[p++] = 7; memcpy(abx_sig + p, "package", 7); p += 7;
    abx_sig[p++] = 0x2f; abx_sig[p++] = 0xff; abx_sig[p++] = 0xff; abx_sig[p++] = 0; abx_sig[p++] = 4; memcpy(abx_sig + p, "name", 4); p += 4;
    abx_sig[p++] = 0; abx_sig[p++] = 19; memcpy(abx_sig + p, "dev.maplesu.manager", 19); p += 19;
    abx_sig[p++] = 0x32; abx_sig[p++] = 0xff; abx_sig[p++] = 0xff; abx_sig[p++] = 0; abx_sig[p++] = 4; memcpy(abx_sig + p, "sigs", 4); p += 4;
    abx_sig[p++] = 0x6f; abx_sig[p++] = 0xff; abx_sig[p++] = 0xff; abx_sig[p++] = 0; abx_sig[p++] = 5; memcpy(abx_sig + p, "count", 5); p += 5;
    abx_sig[p++] = 0; abx_sig[p++] = 0; abx_sig[p++] = 0; abx_sig[p++] = 1;
    abx_sig[p++] = 0x6f; abx_sig[p++] = 0xff; abx_sig[p++] = 0xff; abx_sig[p++] = 0; abx_sig[p++] = 13; memcpy(abx_sig + p, "schemeVersion", 13); p += 13;
    abx_sig[p++] = 0; abx_sig[p++] = 0; abx_sig[p++] = 0; abx_sig[p++] = 3;
    abx_sig[p++] = 0x32; abx_sig[p++] = 0xff; abx_sig[p++] = 0xff; abx_sig[p++] = 0; abx_sig[p++] = 4; memcpy(abx_sig + p, "cert", 4); p += 4;
    abx_sig[p++] = 0x6f; abx_sig[p++] = 0xff; abx_sig[p++] = 0xff; abx_sig[p++] = 0; abx_sig[p++] = 5; memcpy(abx_sig + p, "index", 5); p += 5;
    abx_sig[p++] = 0; abx_sig[p++] = 0; abx_sig[p++] = 0; abx_sig[p++] = 0;
    /* 0x4f = ATTR (0x0f) | TYPE_BYTES_HEX (0x40) */
    abx_sig[p++] = 0x4f; abx_sig[p++] = 0xff; abx_sig[p++] = 0xff; abx_sig[p++] = 0; abx_sig[p++] = 3; memcpy(abx_sig + p, "key", 3); p += 3;
    abx_sig[p++] = (sizeof(big_cert) >> 8) & 0xff; abx_sig[p++] = sizeof(big_cert) & 0xff;
    memcpy(abx_sig + p, big_cert, sizeof(big_cert)); p += sizeof(big_cert);
    abx_sig[p++] = 0x33; abx_sig[p++] = 0xff; abx_sig[p++] = 0xff; abx_sig[p++] = 0; abx_sig[p++] = 4; memcpy(abx_sig + p, "cert", 4); p += 4;
    abx_sig[p++] = 0x33; abx_sig[p++] = 0xff; abx_sig[p++] = 0xff; abx_sig[p++] = 0; abx_sig[p++] = 4; memcpy(abx_sig + p, "sigs", 4); p += 4;
    abx_sig[p++] = 0x33; abx_sig[p++] = 0xff; abx_sig[p++] = 0xff; abx_sig[p++] = 0; abx_sig[p++] = 7; memcpy(abx_sig + p, "package", 7); p += 7;
    abx_sig[p++] = 0x33; abx_sig[p++] = 0xff; abx_sig[p++] = 0xff; abx_sig[p++] = 0; abx_sig[p++] = 8; memcpy(abx_sig + p, "packages", 8); p += 8;
    abx_sig[p++] = 0x11;

    struct msu_manager_apk_pin big_pin = {0}, big_verified = {0};
    big_pin.certificate_size = sizeof(big_cert);
    big_pin.minimum_generation = 2;
    fake_sha256(NULL, big_cert, sizeof(big_cert), big_pin.certificate_sha256);
    struct msu_record_bytes b_abx_sig = { abx_sig, p };
    rc = msu_read_install_signing(b_abx_sig, "dev.maplesu.manager", ws, &big_pin, NULL, fake_sha256, &big_verified);
    assert_eq(rc, 0, "ABX TYPE_BYTES_HEX (0x40) with 1600-byte RSA-4096 cert");

    /* Build synthetic APK with V2 + V3 + AGP Dependency Block (0x504b4453) + 16KB Alignment Block (0xd9952905) */
    msu_apk_u8 *apk_buf = calloc(1, 32768);
    if (!apk_buf) return 2;
    size_t a = 0;
    const char *gen_name = "assets/ksu_manager_gen7";
    size_t gen_name_len = strlen(gen_name);
    /* Local file header @ offset 0 */
    put_u32(apk_buf, &a, 0x04034b50U);
    put_u16(apk_buf, &a, 20); put_u16(apk_buf, &a, 0); put_u16(apk_buf, &a, 0);
    put_u16(apk_buf, &a, 0); put_u16(apk_buf, &a, 0);
    put_u32(apk_buf, &a, 0); put_u32(apk_buf, &a, 0); put_u32(apk_buf, &a, 0);
    put_u16(apk_buf, &a, (uint16_t)gen_name_len); put_u16(apk_buf, &a, 0);
    memcpy(apk_buf + a, gen_name, gen_name_len); a += gen_name_len;

    /* APK Signing Block */
    msu_apk_u8 v2_val[4608], v3_val[4608];
    size_t v2_len = build_signer_block(v2_val, big_cert, sizeof(big_cert), 2);
    size_t v3_len = build_signer_block(v3_val, big_cert, sizeof(big_cert), 3);
    size_t pairs_bytes = (8 + 4 + v2_len) + (8 + 4 + v3_len) + (8 + 4 + 8) + (8 + 4 + 16);
    uint64_t block_size_field = (uint64_t)(pairs_bytes + 24);
    put_u64(apk_buf, &a, block_size_field);
    put_u64(apk_buf, &a, 4 + v2_len); put_u32(apk_buf, &a, 0x7109871aU);
    memcpy(apk_buf + a, v2_val, v2_len); a += v2_len;
    put_u64(apk_buf, &a, 4 + v3_len); put_u32(apk_buf, &a, 0xf05368c0U);
    memcpy(apk_buf + a, v3_val, v3_len); a += v3_len;
    /* AGP DEPENDENCY_INFO_BLOCK_ID (0x504b4453) */
    put_u64(apk_buf, &a, 4 + 8); put_u32(apk_buf, &a, 0x504b4453U);
    a += 8;
    /* Android 16/17 Page Alignment / Unknown Block (0xd9952905) */
    put_u64(apk_buf, &a, 4 + 16); put_u32(apk_buf, &a, 0xd9952905U);
    a += 16;
    put_u64(apk_buf, &a, block_size_field);
    memcpy(apk_buf + a, "APK Sig Block 42", 16); a += 16;

    /* Central Directory */
    size_t cd_off = a;
    put_u32(apk_buf, &a, 0x02014b50U);
    put_u16(apk_buf, &a, 20); put_u16(apk_buf, &a, 20); put_u16(apk_buf, &a, 0); put_u16(apk_buf, &a, 0);
    put_u16(apk_buf, &a, 0); put_u16(apk_buf, &a, 0);
    put_u32(apk_buf, &a, 0); put_u32(apk_buf, &a, 0); put_u32(apk_buf, &a, 0);
    put_u16(apk_buf, &a, (uint16_t)gen_name_len); put_u16(apk_buf, &a, 0); put_u16(apk_buf, &a, 0);
    put_u16(apk_buf, &a, 0); put_u16(apk_buf, &a, 0);
    put_u32(apk_buf, &a, 0); put_u32(apk_buf, &a, 0);
    memcpy(apk_buf + a, gen_name, gen_name_len); a += gen_name_len;
    size_t cd_size = a - cd_off;

    /* EOCD */
    put_u32(apk_buf, &a, 0x06054b50U);
    put_u16(apk_buf, &a, 0); put_u16(apk_buf, &a, 0);
    put_u16(apk_buf, &a, 1); put_u16(apk_buf, &a, 1);
    put_u32(apk_buf, &a, (uint32_t)cd_size);
    put_u32(apk_buf, &a, (uint32_t)cd_off);
    put_u16(apk_buf, &a, 0);

    struct mem_apk mem = { apk_buf, a };
    struct msu_apk_source src = {
        .context = &mem,
        .length = a,
        .read_at = mem_apk_read,
        .sha256 = fake_sha256,
        .cert_scratch = ws->cert_scratch,
        .cert_scratch_bytes = sizeof(ws->cert_scratch),
    };
    msu_apk_u32 gen = 0;
    assert_eq(msu_manager_apk_identity(&src, &big_pin, &gen), 1,
        "V2+V3+AGP+Alignment APK with 1600-byte RSA-4096 cert passes direct pin check");
    assert_eq((int)gen, 7, "APK generation extracted");

    /* Test msu_read_observed_record_identity with non-ASCII UTF-8 OEM packages & negative <shared-user> userId */
    const char *obs_xml =
        "<?xml version='1.0' encoding='utf-8' standalone='yes' ?>\r\n"
        "<packages>\r\n"
        "  <package name=\"com.vivo.\xE6\xA9\x98\xE5\xAD\x90\" codePath=\"/system/app/VivoOem\" userId=\"10055\" it=\"100\" />\r\n"
        "  <shared-user name=\"com.vivo.shared.\xE7\xB3\xBB\xE7\xBB\x9F\" userId=\"-1\" />\r\n"
        "  <package name=\"bin.mt.plus\" codePath=\"/data/app/~~mt==/bin.mt.plus-1==\" userId=\"10321\" it=\"189abcdef01\">\r\n"
        "    <sigs count=\"1\" schemeVersion=\"3\">\r\n"
        "      <cert index=\"0\" key=\"3082010a02820101\" />\r\n"
        "    </sigs>\r\n"
        "  </package>\r\n"
        "</packages>\r\n";
    struct msu_observed_identity_workspace *obs_ws = calloc(1, sizeof(*obs_ws));
    if (!obs_ws) return 2;
    struct msu_record_bytes b_obs_xml = { (const msu_rec_u8 *)obs_xml, strlen(obs_xml) };
    struct msu_observed_record_identity obs_id = {0};
    rc = msu_read_observed_record_identity(b_obs_xml, b_no_user, 10321, "bin.mt.plus",
        obs_ws, fake_sha256_noctx, &obs_id);
    assert_eq(rc, 0, "observed_record_identity tolerates non-ASCII OEM packages & negative shared-user userId");
    assert_eq((int)obs_id.signer_count, 1, "observed_record_identity extracted MT signer");
    free(obs_ws);

    /* Test Android 14-17 it="0" + per-user first-install-time, nameless unrelated <package>,
     * unrelated vendor <cert> outside <sigs>, trailing '/' codePath, tabs + 2-col sharedUserId
     * summary rows in packages.list, ABX trailing NULs, ABX int inst, and fallback helpers. */
    const char *a17_list =
        "  com.oem.a\t10050\t0\t/data/user/0/com.oem.a\tdefault:targetSdkVersion=36\tnone  \r\n"
        "\tdev.maplesu.manager\t\t10234\t0\t/data/user/0/dev.maplesu.manager\tdefault:targetSdkVersion=36\tnone\r\n"
        "bin.mt.plus   10321   0   /data/user/0/bin.mt.plus   default:targetSdkVersion=36   none\n"
        "com.android.shell 2000 0 /data/user_de/0/com.android.shell platform:privapp:targetSdkVersion=36 none 0 37 1 @system\n"
        "com.android.mms 10069 0 /data/user/0/com.android.mms platform:privapp:targetSdkVersion=37 none 0 866155 1 @system\n"
        "com.vivo.gallery 10255 0 /data/user/0/com.vivo.gallery platform:targetSdkVersion=36 none 0 30302 1 @system\n"
        "android.uid.shell 2000\n"
        "com.android.mms 10069\r\n"
        "com.vivo.gallery.sharedId\t10255\n";
    const char *a17_xml =
        "<?xml version='1.0' encoding='utf-8' standalone='yes' ?>\n"
        "<packages>\n"
        "  <package codePath=\"/system/app/NamelessStub\" userId=\"10099\" />\n"
        "  <package name=\"com.vivo.vendor\" codePath=\"/system/app/Vendor\" userId=\"10088\" it=\"0\">\n"
        "    <vendor-ext><cert index=\"not_a_number\" key=\"deadbeef\" /></vendor-ext>\n"
        "  </package>\n"
        "  <package name=\"dev.maplesu.manager\" codePath=\"/data/app/~~abc==/dev.maplesu.manager-xyz==/\" userId=\"10234\" it=\"0\">\n"
        "    <sigs count=\"1\" schemeVersion=\"3\">\n"
        "      <cert index=\"0\" key=\"3082010a02820101\" />\n"
        "    </sigs>\n"
        "  </package>\n"
        "  <package name=\"bin.mt.plus\" codePath=\"/data/app/~~mt==/bin.mt.plus-1==/\" userId=\"10321\" it=\"0\">\n"
        "    <sigs count=\"1\" schemeVersion=\"3\">\n"
        "      <cert index=\"1\" key=\"3082010a02820101\" />\n"
        "    </sigs>\n"
        "  </package>\n"
        "  <package name=\"com.android.shell\" codePath=\"/system/priv-app/Shell\" sharedUserId=\"2000\" it=\"0\">\n"
        "    <sigs count=\"1\" schemeVersion=\"3\">\n"
        "      <cert index=\"0\" key=\"3082010a02820101\" />\n"
        "    </sigs>\n"
        "  </package>\n"
        "  <package name=\"com.android.mms\" codePath=\"/system/priv-app/Mms\" sharedUserId=\"10069\" it=\"0\">\n"
        "    <sigs count=\"1\" schemeVersion=\"3\">\n"
        "      <cert index=\"0\" key=\"3082010a02820101\" />\n"
        "    </sigs>\n"
        "  </package>\n"
        "  <shared-user name=\"android.uid.shell\" userId=\"2000\" />\n"
        "  <shared-user name=\"com.android.mms\" userId=\"10069\" />\n"
        "</packages>\n";
    const char *a17_user =
        "<?xml version='1.0' encoding='utf-8' standalone='yes' ?>\n"
        "<package-restrictions>\n"
        "  <pkg inst=\"false\" />\n"
        "  <pkg name=\"dev.maplesu.manager\" inst=\"1\" first-install-time=\"19500000000\" />\n"
        "  <pkg name=\"bin.mt.plus\" inst=\"true\" first-install-time=\"19600000000\" />\n"
        "  <pkg name=\"com.android.shell\" inst=\"1\" first-install-time=\"19700000000\" />\n"
        "  <pkg name=\"com.android.mms\" inst=\"1\" first-install-time=\"19800000000\" />\n"
        "  <pkg name=\"com.vivo.gallery\" inst=\"1\" first-install-time=\"19900000000\" />\n"
        "</package-restrictions>\n";
    struct msu_record_bytes b_a17_list = { (const msu_rec_u8 *)a17_list, strlen(a17_list) };
    struct msu_record_bytes b_a17_xml = { (const msu_rec_u8 *)a17_xml, strlen(a17_xml) };
    struct msu_record_bytes b_a17_user = { (const msu_rec_u8 *)a17_user, strlen(a17_user) };
    rc = msu_read_install_records(b_a17_list, b_a17_xml, b_a17_user, 10234, "dev.maplesu.manager", ws, &out);
    assert_eq(rc, 0, "Android 17 nameless package + trailing slash codePath + tabbed packages.list");
    if (strcmp(out.apk_path, "/data/app/~~abc==/dev.maplesu.manager-xyz==/base.apk") != 0) {
        fprintf(stderr, "FAIL unexpected trailing-slash apk_path: %s\n", out.apk_path);
        return 1;
    }
    rc = msu_read_install_list_and_user(b_a17_list, b_a17_user, 10234, "dev.maplesu.manager", ws);
    assert_eq(rc, 0, "msu_read_install_list_and_user passes valid Manager");
    rc = msu_read_install_signing(b_a17_xml, "dev.maplesu.manager", ws, &pin, NULL, fake_sha256, &verified);
    assert_eq(rc, 0, "msu_read_install_signing ignores unrelated vendor <cert key=...> outside <sigs>");
    rc = msu_read_observed_list_and_user(b_a17_list, b_a17_user, 10321, "bin.mt.plus", ws);
    assert_eq(rc, 0, "msu_read_observed_list_and_user passes valid app");
    rc = msu_read_observed_install_records(b_a17_list, b_a17_xml, b_a17_user, 2000, "com.android.shell", ws, &out);
    assert_eq(rc, 0, "uid=2000 com.android.shell ignores 2-col android.uid.shell sharedUserId row");
    rc = msu_read_observed_install_records(b_a17_list, b_a17_xml, b_a17_user, 2000, "android.uid.shell", ws, &out);
    assert_eq(rc, -2, "2-col sharedUserId android.uid.shell is not treated as an installed package");
    rc = msu_read_observed_install_records(b_a17_list, b_a17_xml, b_a17_user, 10069, "com.android.mms", ws, &out);
    assert_eq(rc, 0, "same-named 2-col sharedUserId com.android.mms does not trigger duplicate match");
    rc = msu_read_install_list_and_user(b_a17_list, b_a17_user, 10255, "com.vivo.gallery", ws);
    assert_eq(rc, 0, "2-col com.vivo.gallery.sharedId does not trigger !shared_allowed rejection");

    const char *bad_1col = "dev.maplesu.manager\n";
    struct msu_record_bytes b_bad_1col = { (const msu_rec_u8 *)bad_1col, strlen(bad_1col) };
    rc = msu_read_install_list_and_user(b_bad_1col, b_a17_user, 10234, "dev.maplesu.manager", ws);
    assert_eq(rc, -1, "truncated 1-column packages.list row preserves parse error -1");

    const char *bad_2col =
        "dev.maplesu.manager 10234 0 /data/user/0/dev.maplesu.manager default none\n"
        "android.uid.shell not_a_uid\n";
    struct msu_record_bytes b_bad_2col = { (const msu_rec_u8 *)bad_2col, strlen(bad_2col) };
    rc = msu_read_install_list_and_user(b_bad_2col, b_a17_user, 10234, "dev.maplesu.manager", ws);
    assert_eq(rc, -1, "corrupted non-numeric 2-column row preserves parse error -1");

    struct msu_observed_identity_workspace *obs_ws2 = calloc(1, sizeof(*obs_ws2));
    if (!obs_ws2) return 2;
    struct msu_observed_record_identity obs_id2 = {0};
    rc = msu_read_observed_record_identity(b_a17_xml, b_a17_user, 10321, "bin.mt.plus",
        obs_ws2, fake_sha256_noctx, &obs_id2);
    assert_eq(rc, 0, "Android 17 it=0 in packages.xml resolved from per-user first-install-time");
    if (obs_id2.first_install_ms != 0x19600000000ULL) {
        fprintf(stderr, "FAIL unexpected first_install_ms: %llu\n", (unsigned long long)obs_id2.first_install_ms);
        return 1;
    }
    free(obs_ws2);

    /* Test ABX trailing NUL padding and ABX integer inst=1 / inst=0 */
    msu_rec_u8 abx_user[256];
    size_t pu2 = 0;
    memcpy(abx_user + pu2, "ABX\0", 4); pu2 += 4;
    abx_user[pu2++] = 0x10;
    abx_user[pu2++] = 0x22; abx_user[pu2++] = 0; abx_user[pu2++] = 20;
    memcpy(abx_user + pu2, "package-restrictions", 20); pu2 += 20;
    abx_user[pu2++] = 0x22; abx_user[pu2++] = 0; abx_user[pu2++] = 3;
    memcpy(abx_user + pu2, "pkg", 3); pu2 += 3;
    abx_user[pu2++] = 0x2f; abx_user[pu2++] = 0xff; abx_user[pu2++] = 0xff;
    abx_user[pu2++] = 0; abx_user[pu2++] = 4; memcpy(abx_user + pu2, "name", 4); pu2 += 4;
    abx_user[pu2++] = 0; abx_user[pu2++] = 19; memcpy(abx_user + pu2, "dev.maplesu.manager", 19); pu2 += 19;
    abx_user[pu2++] = 0x6f; abx_user[pu2++] = 0xff; abx_user[pu2++] = 0xff;
    abx_user[pu2++] = 0; abx_user[pu2++] = 4; memcpy(abx_user + pu2, "inst", 4); pu2 += 4;
    size_t inst_val_off = pu2;
    abx_user[pu2++] = 0; abx_user[pu2++] = 0; abx_user[pu2++] = 0; abx_user[pu2++] = 1;
    abx_user[pu2++] = 0x23; abx_user[pu2++] = 0; abx_user[pu2++] = 3;
    memcpy(abx_user + pu2, "pkg", 3); pu2 += 3;
    abx_user[pu2++] = 0x23; abx_user[pu2++] = 0; abx_user[pu2++] = 20;
    memcpy(abx_user + pu2, "package-restrictions", 20); pu2 += 20;
    abx_user[pu2++] = 0x11;
    abx_user[pu2++] = 0x00; abx_user[pu2++] = 0x00; abx_user[pu2++] = 0x00;
    struct msu_record_bytes b_abx_user = { abx_user, pu2 };
    rc = msu_read_install_list_and_user(b_a17_list, b_abx_user, 10234, "dev.maplesu.manager", ws);
    assert_eq(rc, 0, "ABX per-user int inst=1 + trailing NUL padding passes");
    abx_user[inst_val_off + 3] = 0;
    rc = msu_read_install_list_and_user(b_a17_list, b_abx_user, 10234, "dev.maplesu.manager", ws);
    assert_eq(rc, -2, "ABX per-user int inst=0 rejected for Manager");
    rc = msu_read_observed_list_and_user(b_a17_list, b_abx_user, 10234, "dev.maplesu.manager", ws);
    assert_eq(rc, -3, "ABX per-user int inst=0 returns -3 for observed app");

    /* Test msu_apk_extract_signers (V2+V3, V2+V3+V3.1 rotation, V2 multi-signer, V2 stripping protection, unsigned) */
    struct msu_apk_signers *ext = calloc(1, sizeof(*ext));
    struct msu_observed_identity_workspace *ext_ws = calloc(1, sizeof(*ext_ws));
    if (!ext || !ext_ws) return 2;
    src.cert_scratch = ext_ws->certificate;
    src.cert_scratch_bytes = sizeof(ext_ws->certificate);
    assert_eq(msu_apk_extract_signers(&src, ext), 1, "msu_apk_extract_signers extracts V2+V3 APK signer");
    assert_eq((int)ext->count, 1, "V2+V3 APK has 1 primary signer");
    assert_eq((int)ext->v31_count, 0, "V2+V3 APK has 0 V3.1 signers");
    assert_eq(memcmp(ext->digests[0], big_pin.certificate_sha256, 32), 0, "V3 signer SHA-256 matches");

    /* Build V2 + V3 (cert A) + V3.1 (rotated cert B) APK */
    msu_rec_u8 cert_b[512], cert_b_sha[32];
    for (size_t i = 0; i < sizeof(cert_b); ++i) cert_b[i] = (msu_rec_u8)((i * 13U + 0x55U) & 0xffU);
    fake_sha256(NULL, cert_b, sizeof(cert_b), cert_b_sha);
    msu_apk_u8 v31_val[2048];
    size_t v31_len = build_signer_block(v31_val, cert_b, sizeof(cert_b), 3);
    a = 0;
    put_u32(apk_buf, &a, 0x04034b50U);
    put_u16(apk_buf, &a, 20); put_u16(apk_buf, &a, 0); put_u16(apk_buf, &a, 0);
    put_u16(apk_buf, &a, 0); put_u16(apk_buf, &a, 0);
    put_u32(apk_buf, &a, 0); put_u32(apk_buf, &a, 0); put_u32(apk_buf, &a, 0);
    put_u16(apk_buf, &a, 4); put_u16(apk_buf, &a, 0);
    memcpy(apk_buf + a, "test", 4); a += 4;
    pairs_bytes = (8 + 4 + v2_len) + (8 + 4 + v3_len) + (8 + 4 + v31_len);
    block_size_field = (uint64_t)(pairs_bytes + 24);
    put_u64(apk_buf, &a, block_size_field);
    put_u64(apk_buf, &a, 4 + v2_len); put_u32(apk_buf, &a, 0x7109871aU);
    memcpy(apk_buf + a, v2_val, v2_len); a += v2_len;
    put_u64(apk_buf, &a, 4 + v3_len); put_u32(apk_buf, &a, 0xf05368c0U);
    memcpy(apk_buf + a, v3_val, v3_len); a += v3_len;
    put_u64(apk_buf, &a, 4 + v31_len); put_u32(apk_buf, &a, 0x1b93ad61U);
    memcpy(apk_buf + a, v31_val, v31_len); a += v31_len;
    put_u64(apk_buf, &a, block_size_field);
    memcpy(apk_buf + a, "APK Sig Block 42", 16); a += 16;
    cd_off = a;
    put_u32(apk_buf, &a, 0x02014b50U);
    put_u16(apk_buf, &a, 20); put_u16(apk_buf, &a, 20); put_u16(apk_buf, &a, 0); put_u16(apk_buf, &a, 0);
    put_u16(apk_buf, &a, 0); put_u16(apk_buf, &a, 0);
    put_u32(apk_buf, &a, 0); put_u32(apk_buf, &a, 0); put_u32(apk_buf, &a, 0);
    put_u16(apk_buf, &a, 4); put_u16(apk_buf, &a, 0); put_u16(apk_buf, &a, 0);
    put_u16(apk_buf, &a, 0); put_u16(apk_buf, &a, 0);
    put_u32(apk_buf, &a, 0); put_u32(apk_buf, &a, 0);
    memcpy(apk_buf + a, "test", 4); a += 4;
    cd_size = a - cd_off;
    put_u32(apk_buf, &a, 0x06054b50U);
    put_u16(apk_buf, &a, 0); put_u16(apk_buf, &a, 0);
    put_u16(apk_buf, &a, 1); put_u16(apk_buf, &a, 1);
    put_u32(apk_buf, &a, (uint32_t)cd_size);
    put_u32(apk_buf, &a, (uint32_t)cd_off);
    put_u16(apk_buf, &a, 0);
    mem.len = a;
    src.length = a;
    assert_eq(msu_apk_extract_signers(&src, ext), 1, "msu_apk_extract_signers extracts V2+V3+V3.1 rotated APK");
    assert_eq((int)ext->count, 1, "V3 primary signer count == 1");
    assert_eq((int)ext->v31_count, 1, "V3.1 rotated signer count == 1");
    assert_eq(memcmp(ext->digests[0], big_pin.certificate_sha256, 32), 0, "V3 primary signer digest matches");
    assert_eq(memcmp(ext->v31_digests[0], cert_b_sha, 32), 0, "V3.1 rotated signer digest matches");

    /* Build V2-only APK whose V2 block carries stripping protection 0xbeeff00d == 3 (must be rejected without V3) */
    a = 0;
    put_u32(apk_buf, &a, 0x04034b50U);
    put_u16(apk_buf, &a, 20); put_u16(apk_buf, &a, 0); put_u16(apk_buf, &a, 0);
    put_u16(apk_buf, &a, 0); put_u16(apk_buf, &a, 0);
    put_u32(apk_buf, &a, 0); put_u32(apk_buf, &a, 0); put_u32(apk_buf, &a, 0);
    put_u16(apk_buf, &a, 4); put_u16(apk_buf, &a, 0);
    memcpy(apk_buf + a, "test", 4); a += 4;
    pairs_bytes = (8 + 4 + v2_len);
    block_size_field = (uint64_t)(pairs_bytes + 24);
    put_u64(apk_buf, &a, block_size_field);
    put_u64(apk_buf, &a, 4 + v2_len); put_u32(apk_buf, &a, 0x7109871aU);
    memcpy(apk_buf + a, v2_val, v2_len); a += v2_len;
    put_u64(apk_buf, &a, block_size_field);
    memcpy(apk_buf + a, "APK Sig Block 42", 16); a += 16;
    cd_off = a;
    put_u32(apk_buf, &a, 0x02014b50U);
    put_u16(apk_buf, &a, 20); put_u16(apk_buf, &a, 20); put_u16(apk_buf, &a, 0); put_u16(apk_buf, &a, 0);
    put_u16(apk_buf, &a, 0); put_u16(apk_buf, &a, 0);
    put_u32(apk_buf, &a, 0); put_u32(apk_buf, &a, 0); put_u32(apk_buf, &a, 0);
    put_u16(apk_buf, &a, 4); put_u16(apk_buf, &a, 0); put_u16(apk_buf, &a, 0);
    put_u16(apk_buf, &a, 0); put_u16(apk_buf, &a, 0);
    put_u32(apk_buf, &a, 0); put_u32(apk_buf, &a, 0);
    memcpy(apk_buf + a, "test", 4); a += 4;
    cd_size = a - cd_off;
    put_u32(apk_buf, &a, 0x06054b50U);
    put_u16(apk_buf, &a, 0); put_u16(apk_buf, &a, 0);
    put_u16(apk_buf, &a, 1); put_u16(apk_buf, &a, 1);
    put_u32(apk_buf, &a, (uint32_t)cd_size);
    put_u32(apk_buf, &a, (uint32_t)cd_off);
    put_u16(apk_buf, &a, 0);
    mem.len = a;
    src.length = a;
    assert_eq(msu_apk_extract_signers(&src, ext), 0, "V2-only APK with stripping protection 0xbeeff00d=3 rejected");

    /* Test msu_read_observed_user_install_time standalone fallback & 8-byte workspace->certificate alignment */
    assert_eq((int)(((size_t)(uintptr_t)ext_ws->certificate) & 7U), 0,
        "workspace->certificate is 8-byte aligned for msu_observed_record_identity");
    msu_rec_u64 user_ft = 0;
    assert_eq(msu_read_observed_user_install_time(b_a17_user, "bin.mt.plus", ext_ws, &user_ft), 0,
        "msu_read_observed_user_install_time reads per-user first-install-time without packages.xml");
    assert_eq(user_ft == 0x19600000000ULL ? 1 : 0, 1, "per-user first-install-time matches 0x19600000000");
    assert_eq(msu_read_observed_user_install_time(b_no_user, "bin.mt.plus", ext_ws, &user_ft), -1,
        "msu_read_observed_user_install_time rejects empty per-user doc");

    free(ext);
    free(ext_ws);
    free(apk_buf);
    free(ws);
    printf("PASS install_records & apk_identity host tests\n");
    return 0;
}
