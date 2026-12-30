/**
 * @file test_stamp.cpp
 * RNS 1.6 network stamps (include/RNSStamp.h) and the announce paths
 * that carry them, against vectors checked with RNS 1.6.2.
 *
 * Uses the REAL rweather/Crypto SHA-256, Ed25519, Curve25519 and AES
 * (the XOR "SHA-256" stub in the older tests cannot check a stamp).
 *
 * Build and run:   test/run_stamp_test.sh            (fast checks)
 *                  test/run_stamp_test.sh --search   (+ one full 25-bit search, timed)
 *
 * or by hand, from the repository root (C = .pio/libdeps/<env>/Crypto):
 *   g++ -std=c++17 -O2 -DNATIVE_TEST -Iinclude -I$C test/test_stamp.cpp \
 *       $C/SHA256.cpp $C/SHA512.cpp $C/Hash.cpp $C/Crypto.cpp $C/Ed25519.cpp \
 *       $C/Curve25519.cpp $C/BigNumberUtil.cpp $C/AES256.cpp $C/AESCommon.cpp \
 *       $C/BlockCipher.cpp -o /tmp/test_stamp && /tmp/test_stamp
 */
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <cstdlib>
#include <ctime>

#ifndef NATIVE_TEST
#define NATIVE_TEST
#endif

// ── Real crypto ───────────────────────────────────────────
#include <SHA256.h>
#include <Ed25519.h>
#include <Curve25519.h>
#include <AES.h>
#include <RNG.h>

// The library's RNG.cpp needs Arduino.h; only rand() is referenced on the
// host (key generation), and the tests use fixed keys.
RNGClass::RNGClass() {}
RNGClass::~RNGClass() {}
void RNGClass::rand(uint8_t* data, size_t len) { for (size_t i = 0; i < len; i++) data[i] = (uint8_t)::rand(); }
RNGClass RNG;

// ── Host stand-ins for what the headers expect from Arduino ──
#define F(x) x
#define HEX 16
struct SerialStub {
    template <typename... A> void print(A...) {}
    template <typename... A> void println(A...) {}
};
static SerialStub Serial;
namespace RNSEntropy {
    inline void begin() {}
    inline void randomBytes(uint8_t* out, size_t len) { RNG.rand(out, len); }
}

#define private public
#include "RNSPacket.h"
#include "RNSIdentity.h"
#include "RNSStamp.h"
#include "RNSTransport.h"
#undef private

class RNSRadio {
public:
    bool hwReady = true;
    bool transmit(const uint8_t*, uint16_t) { return true; }
};
void RNSTransport::forwardPacket(RNSPacket&, PathEntry*) { stats.fwdPackets++; stats.txPackets++; }
void RNSTransport::processAnnounceQueue(uint32_t) {}

static int ok = 0, bad = 0;
static void chk(bool c, const char* m) { printf("  %s %s\n", c ? "PASS" : "FAIL", m); c ? ok++ : bad++; }

static uint16_t unhex(const char* hex, uint8_t* out, uint16_t max) {
    uint16_t n = 0;
    auto nib = [](char c) -> int { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1; };
    while (hex[0] && hex[1] && n < max) {
        if (nib(hex[0]) < 0) { hex++; continue; }          // skip whitespace
        out[n++] = (uint8_t)((nib(hex[0]) << 4) | nib(hex[1]));
        hex += 2;
    }
    return n;
}
static bool eqHex(const uint8_t* got, uint16_t len, const char* hex) {
    uint8_t want[512];
    uint16_t n = unhex(hex, want, sizeof(want));
    return n == len && memcmp(got, want, len) == 0;
}

/** Identity from RNS private-key bytes: X25519 private (32) + Ed25519 seed (32). */
static void identityFromPrivate(RNSIdentity& id, const uint8_t prv[64]) {
    uint8_t xPrv[32], xPub[32], edPub[32], edPrv[64] = {0};
    memcpy(xPrv, prv, 32);
    uint8_t clamped[32]; memcpy(clamped, xPrv, 32);
    clamped[0] &= 0xF8; clamped[31] = (uint8_t)((clamped[31] & 0x7F) | 0x40);
    Curve25519::eval(xPub, clamped, nullptr);
    memcpy(edPrv, prv + 32, 32);
    Ed25519::derivePublicKey(edPub, edPrv);
    id.load(xPrv, edPrv, xPub, edPub);
}

// ── Vectors (RNS 1.6.2, 2026-12-30). Published test key: never use on a node. ──
static const char* V_PUB =
    "8f40c5adb68f25624ae5b214ea767a6ec94d829d3d7b5e1ad1ba6f3e2138285f"
    "29acbae141bccaf0b22e1a94d34d0bc7361e526d0bfe12c89794bc9322966dd7";
static const char* V_LXMF_NAMEHASH = "6ec60bc318e2c0f0d908";
static const char* V_LXMF_DEST     = "fae321c442e3c9bdcd7a3e79d850e03c";
static const char* V_LXMF_STAMP    = "9e9bd52b18d5d4ab28bcd1e07496";
static const char* V_LXMF_SHA      = "000000056da8ed658823c165f54a1e4f77781bfb0dba9c10c343b59d8fdec460";
static const char* V_LXMF_WEAK     = "96fab92a4c1445cef147e12ae01f";
static const char* V_DISC_NAMEHASH = "55aa39e85c3e045e9cb1";
static const char* V_DISC_DEST     = "ac55d13727413278d32ec8108bc969d8";
static const char* V_DISC_STAMP    = "49d49f38838b4639990dc136bfb0";
static const char* V_DISC_SHA      = "0000000695f8e7f94b594abc2617d4f9500f51af3d98894fb1250d6ccc795552";
static const char* V_ANNOUNCE =
    "0100fae321c442e3c9bdcd7a3e79d850e03c008f40c5adb68f25624ae5b214ea"
    "767a6ec94d829d3d7b5e1ad1ba6f3e2138285f29acbae141bccaf0b22e1a94d3"
    "4d0bc7361e526d0bfe12c89794bc9322966dd76ec60bc318e2c0f0d908010101"
    "0101010101010167f711589eac896c040304490535278a1dee84f3d8499b5855"
    "48b01a4cfa8394e1cc79f7c63805c7fb340aeb39a5af27435006ee7b5bfc4214"
    "5e31c10a9f2d0991ae52617454756e6e656c2054657374c1009e9bd52b18d5d4"
    "ab28bcd1e074960000";

static RNSTransport transport;      // large static tables: keep off the stack
static RNSStamp     stamps;
static RNSPacket    pkt;

int main(int argc, char** argv) {
    const bool fullSearch = (argc > 1 && strcmp(argv[1], "--search") == 0);
    srand((unsigned)time(nullptr));
    printf("=== RNSStamp Tests ===\n");

    uint8_t prv[64];
    for (int i = 0; i < 64; i++) prv[i] = (uint8_t)i;
    RNSIdentity id;
    identityFromPrivate(id, prv);
    uint8_t pub[RNS_KEYSIZE]; id.getPublicKey(pub);

    uint8_t lxStamp[14], lxWeak[14], dcStamp[14];
    unhex(V_LXMF_STAMP, lxStamp, 14); unhex(V_LXMF_WEAK, lxWeak, 14); unhex(V_DISC_STAMP, dcStamp, 14);

    // ── 1. Stamp vectors ──────────────────────────────────
    printf("-- stamp vectors\n");
    stamps.begin(&id);
    RNSStamp::SlotState& lx = stamps.slots[RNSStamp::SLOT_LXMF];
    RNSStamp::SlotState& dc = stamps.slots[RNSStamp::SLOT_DISCOVERY];
    chk(eqHex(pub, 64, V_PUB), "public key from the test private key");
    chk(eqHex(lx.nameHash, 10, V_LXMF_NAMEHASH), "lxmf.delivery name hash");
    chk(eqHex(lx.destHash, 16, V_LXMF_DEST), "lxmf.delivery dest hash");
    chk(eqHex(dc.nameHash, 10, V_DISC_NAMEHASH), "discovery name hash");
    chk(eqHex(dc.destHash, 16, V_DISC_DEST), "discovery dest hash");
    {
        uint8_t want[RNS_STAMP_MATERIAL_LEN];
        memcpy(want, lx.destHash, 16); memcpy(want + 16, pub, 64); memcpy(want + 80, lx.nameHash, 10);
        chk(RNS_STAMP_MATERIAL_LEN == 90 && memcmp(lx.material, want, 90) == 0,
            "material = dest hash + public key + name hash (90 bytes)");
        uint8_t digest[32];
        SHA256 sha; sha.reset(); sha.update(lx.material, 90); sha.update(lxStamp, 14); sha.finalize(digest, 32);
        chk(eqHex(digest, 32, V_LXMF_SHA), "lxmf SHA256(material + stamp)");
        sha.reset(); sha.update(dc.material, 90); sha.update(dcStamp, 14); sha.finalize(digest, 32);
        chk(eqHex(digest, 32, V_DISC_SHA), "discovery SHA256(material + stamp)");
    }
    chk(RNS_STAMP_COST == 25, "cost constant is 25");
    chk(RNSStamp::stampValid(lx.material, lxStamp, RNS_STAMP_COST), "lxmf stamp valid at 25");
    chk(RNSStamp::stampValue(lx.material, lxStamp) == 29, "lxmf stamp value 29");
    chk(RNSStamp::stampValid(dc.material, dcStamp, RNS_STAMP_COST), "discovery stamp valid at 25");
    chk(RNSStamp::stampValue(dc.material, dcStamp) == 29, "discovery stamp value 29");
    chk(!RNSStamp::stampValid(lx.material, lxWeak, RNS_STAMP_COST), "weak stamp rejected at 25");
    chk(RNSStamp::stampValue(lx.material, lxWeak) < 24, "weak stamp below the 23.5 RNS floor too");
    chk(!RNSStamp::stampValid(dc.material, lxStamp, RNS_STAMP_COST), "lxmf stamp rejected for discovery");
    chk(!RNSStamp::stampValid(lx.material, dcStamp, RNS_STAMP_COST), "discovery stamp rejected for lxmf");

    // ── adopt / lookup: what /stamps.bin loading relies on ──
    printf("-- adopt and lookup\n");
    chk(stamps.lookup(lx.destHash) == nullptr, "no stamp before adopt");
    chk(!stamps.adopt(lx.destHash, lxWeak), "adopt refuses a weak stamp");
    chk(!stamps.adopt(lx.destHash, dcStamp), "adopt refuses the other destination's stamp");
    chk(!stamps.adopt(dc.destHash, lxStamp), "adopt refuses it the other way round");
    {
        uint8_t other[16]; memset(other, 0x5A, 16);
        chk(!stamps.adopt(other, lxStamp), "adopt refuses an unknown destination (old identity)");
    }
    chk(stamps.adopt(lx.destHash, lxStamp, 1234, 56), "adopt takes the valid lxmf stamp");
    chk(stamps.lookup(lx.destHash) && memcmp(stamps.lookup(lx.destHash), lxStamp, 14) == 0, "lookup by dest hash");
    chk(stamps.lookup(dc.destHash) == nullptr, "discovery slot still empty");
    {
        // A different identity must not accept this identity's stored stamp.
        uint8_t prv2[64]; for (int i = 0; i < 64; i++) prv2[i] = (uint8_t)(0xA0 + i);
        RNSIdentity id2; identityFromPrivate(id2, prv2);
        static RNSStamp s2; s2.begin(&id2);
        chk(!s2.adopt(lx.destHash, lxStamp), "another identity discards the stored entry");
    }

    // ── search scheduling ─────────────────────────────────
    printf("-- search scheduling\n");
    {
        static RNSStamp s; s.begin(&id);
        chk(s.slots[RNSStamp::SLOT_LXMF].wanted && !s.slots[RNSStamp::SLOT_DISCOVERY].wanted,
            "lxmf wanted, discovery off by default");
        s.loop(1000, true);
        chk(s.activeSlot() == RNSStamp::SLOT_LXMF && s.slots[0].tries == 0, "paused: lxmf selected, no tries");
        s.loop(1000, false);
        chk(s.slots[0].tries == RNS_STAMP_TRIES_PER_SLICE || s.slots[0].ready, "one slice = RNS_STAMP_TRIES_PER_SLICE tries");
        s.setWanted(RNSStamp::SLOT_DISCOVERY, true);
        s.loop(1000, false);
        chk(s.activeSlot() == RNSStamp::SLOT_LXMF && !s.slots[1].searching, "one slot at a time, lxmf first");
        s.adopt(lx.destHash, lxStamp);
        s.loop(2000, false);
        chk(s.activeSlot() == RNSStamp::SLOT_DISCOVERY && s.slots[1].searching, "discovery searched once lxmf is ready");
        s.setWanted(RNSStamp::SLOT_DISCOVERY, false);
        chk(s.activeSlot() < 0 && !s.slots[1].searching, "discovery off stops its search");
        chk(s.loop(3000, false) < 0 && !s.anySearching(), "nothing left to search");
    }

    // ── 2. Full announce, byte for byte ───────────────────
    printf("-- announce build\n");
    uint8_t wantAnnounce[256];
    const uint16_t wantLen = unhex(V_ANNOUNCE, wantAnnounce, sizeof(wantAnnounce));
    const uint8_t nameApp[16] = { 0x91, 0xAE, 'R','a','t','T','u','n','n','e','l',' ','T','e','s','t' };
    uint8_t blob[10]; memset(blob, 0x01, 10);
    static uint8_t built[RNS_MTU];
    {
        uint16_t n = RNSTransport::buildAnnounce(id, lx.destHash, lx.nameHash, blob, nameApp, 16, lxStamp, built, RNS_MTU);
        chk(wantLen == 201, "vector is 201 bytes");
        chk(n == 201, "built announce is 201 bytes");
        chk(n == wantLen && memcmp(built, wantAnnounce, n) == 0, "announce matches RNS 1.6.2 vector byte for byte");
        if (n != wantLen || memcmp(built, wantAnnounce, n) != 0) {
            for (uint16_t i = 0; i < n; i++) printf("%02x", built[i]); printf("\n");
        }
        chk(pkt.parse(built, n) && pkt.isAnnounce() && !pkt.contextFlag && pkt.headerType == HEADER_1, "parses as HEADER_1 announce");
        RNSIdentity::AnnounceInfo info;
        chk(RNSIdentity::inspectAnnounce(pkt.destHash, pkt.data, pkt.dataLen, false, &info), "signature verifies (covers the trailer)");
        chk(info.appDataLen == 34, "app data on the wire is 16 + 18 bytes");
        uint16_t stripped = RNSStamp::strippedLength(info.appData, info.appDataLen);
        chk(stripped == 16 && memcmp(info.appData, nameApp, 16) == 0, "stripped app data is the original 16 bytes");

        // Tampering with the stamp breaks the signature.
        static uint8_t bent[RNS_MTU]; memcpy(bent, built, n); bent[n - 5] ^= 0x01;
        chk(pkt.parse(bent, n) && !RNSIdentity::inspectAnnounce(pkt.destHash, pkt.data, pkt.dataLen, false, nullptr),
            "altered trailer fails the signature check");

        // No stamp -> the pre-1.6 announce, 18 bytes shorter.
        uint16_t u = RNSTransport::buildAnnounce(id, lx.destHash, lx.nameHash, blob, nameApp, 16, nullptr, built, RNS_MTU);
        chk(u == 183, "unstamped announce is 183 bytes");
        chk(pkt.parse(built, u) && RNSIdentity::inspectAnnounce(pkt.destHash, pkt.data, pkt.dataLen, false, &info) &&
            info.appDataLen == 16 && RNSStamp::strippedLength(info.appData, info.appDataLen) == 16,
            "unstamped announce verifies, app data untouched");

        // No app data: the trailer IS the app data.
        uint16_t e = RNSTransport::buildAnnounce(id, lx.destHash, lx.nameHash, blob, nullptr, 0, lxStamp, built, RNS_MTU);
        chk(e == 185 && pkt.parse(built, e) &&
            RNSIdentity::inspectAnnounce(pkt.destHash, pkt.data, pkt.dataLen, false, &info) &&
            info.appDataLen == 18 && RNSStamp::strippedLength(info.appData, info.appDataLen) == 0,
            "empty app data: trailer only, strips to nothing");
    }

    // ── 3. Stripping ──────────────────────────────────────
    printf("-- trailer stripping\n");
    {
        uint8_t trailer[18]; RNSStamp::writeTrailer(lxStamp, trailer);
        chk(trailer[0] == 0xC1 && trailer[1] == 0x00 && memcmp(trailer + 2, lxStamp, 14) == 0 &&
            trailer[16] == 0 && trailer[17] == 0, "trailer layout: C1 00 stamp(14) 00 00");

        uint8_t buf[160];
        memcpy(buf, nameApp, 16); memcpy(buf + 16, trailer, 18);
        chk(RNSStamp::strippedLength(buf, 34) == 16, "name: stripped to 16");
        chk(RNSStamp::strippedLength(nameApp, 16) == 16, "name without trailer: left alone");

        const char* msg = "MSG:hello from a stamped RatTunnel";
        uint16_t ml = (uint16_t)strlen(msg);
        memcpy(buf, msg, ml); memcpy(buf + ml, trailer, 18);
        chk(RNSStamp::strippedLength(buf, (uint16_t)(ml + 18)) == ml && memcmp(buf, msg, ml) == 0, "MSG: text: stripped to the text");
        chk(RNSStamp::strippedLength((const uint8_t*)msg, ml) == ml, "MSG: text without trailer: left alone");

        // Longest MSG: the console sends (4 + 75): with the trailer it is 97 bytes,
        // past the receiver's appLen < 96 limit unless the trailer is dropped first.
        char longMsg[80]; memset(longMsg, 'x', 79); memcpy(longMsg, "MSG:", 4); longMsg[79] = 0;
        memcpy(buf, longMsg, 79); memcpy(buf + 79, trailer, 18);
        chk(RNSStamp::strippedLength(buf, 97) == 79, "79-byte MSG: + trailer strips back under the 96 limit");

        chk(RNSStamp::strippedLength(trailer, 18) == 0, "empty payload: trailer alone strips to 0");
        chk(RNSStamp::strippedLength(nullptr, 0) == 0, "no app data at all");

        uint8_t t2[18];
        memcpy(t2, trailer, 18); t2[0] = 0xC0;  chk(RNSStamp::strippedLength(t2, 18) == 18, "wrong marker: left alone");
        memcpy(t2, trailer, 18); t2[1] = 0x01;  chk(RNSStamp::strippedLength(t2, 18) == 18, "non-zero flags: left alone");
        memcpy(t2, trailer, 18); t2[17] = 0x80; chk(RNSStamp::strippedLength(t2, 18) == 18, "top bit of last byte set: left alone");
        chk(RNSStamp::strippedLength(trailer, 17) == 17, "shorter than a trailer: left alone");
    }

    // ── 4. Relay + cache of a stamped announce with a 60-character name ──
    printf("-- relay and cache\n");
    {
        // A remote LXMF node, the shape Sideband/Columba send through another
        // transport: HEADER_2, ratchet (context flag), [name bin8, nil] + stamp trailer.
        uint8_t prvR[64]; for (int i = 0; i < 64; i++) prvR[i] = (uint8_t)(0x40 + i);
        RNSIdentity remote; identityFromPrivate(remote, prvR);
        uint8_t rPub[64]; remote.getPublicKey(rPub);
        uint8_t rDest[16]; RNSIdentity::computeDestHash("lxmf.delivery", rPub, rDest);

        char name[61]; for (int i = 0; i < 60; i++) name[i] = (char)('A' + (i % 26)); name[60] = 0;
        uint8_t app[128]; uint16_t al = 0;
        app[al++] = 0x92; app[al++] = 0xC4; app[al++] = 60; memcpy(app + al, name, 60); al += 60; app[al++] = 0xC0;
        const uint16_t plainAppLen = al;                         // 64
        uint8_t anyStamp[14]; memset(anyStamp, 0x77, 14);        // relays do not judge the stamp
        RNSStamp::writeTrailer(anyStamp, app + al); al += 18;    // 82

        uint8_t ratchet[32]; memset(ratchet, 0x3C, 32);
        static uint8_t data[RNS_MTU]; uint16_t dl = 0;
        memcpy(data, rPub, 64); dl += 64;
        memcpy(data + dl, lx.nameHash, 10); dl += 10;            // lxmf.delivery name hash
        memset(data + dl, 0x02, 10); dl += 10;
        memcpy(data + dl, ratchet, 32); dl += 32;
        static uint8_t signedBuf[RNS_MTU]; uint16_t sl = 0;
        memcpy(signedBuf, rDest, 16); sl += 16;
        memcpy(signedBuf + sl, data, dl); sl += dl;
        memcpy(signedBuf + sl, app, al); sl += al;
        uint8_t sig[64]; remote.sign(signedBuf, sl, sig);
        memcpy(data + dl, sig, 64); dl += 64;
        memcpy(data + dl, app, al); dl += al;

        static uint8_t raw[RNS_MTU]; uint16_t rl = 0;
        raw[rl++] = (uint8_t)((HEADER_2 << 6) | (1 << 5) | (TRANSPORT << 4) | (SINGLE << 2) | ANNOUNCE);
        raw[rl++] = 2;                                            // hops so far
        memset(raw + rl, 0xB7, 16); rl += 16;                     // previous transport
        memcpy(raw + rl, rDest, 16); rl += 16;
        raw[rl++] = 0x00;
        memcpy(raw + rl, data, dl); rl += dl;
        chk(rl == 297, "stamped 60-char HEADER_2 ratchet announce is 297 bytes");
        chk(rl > 256 && rl <= ANNOUNCE_CACHE_RAW_MAX, "longer than the old 256 cache limit, within the new one");

        RNSRadio rad;
        transport.begin(&id, (RNSRadio*)&rad);
        transport.ingestPacket(raw, rl);
        chk(transport.stats.announces == 1 && transport.stats.invalidPackets == 0, "announce accepted");
        chk(transport.lookupPath(rDest) != nullptr && transport.lookupPath(rDest)->hops == 2, "path learned");

        // Relayed copy: our transport header, hops + 1, announce data unchanged.
        int queued = -1;
        for (int i = 0; i < ANNOUNCE_QUEUE_MAX; i++) if (transport.announceQueue[i].pending) { queued = i; break; }
        chk(queued >= 0, "rebroadcast queued");
        if (queued >= 0) {
            static RNSPacket out;
            chk(out.parse(transport.announceQueue[queued].raw, transport.announceQueue[queued].rawLen), "relayed packet parses");
            chk(out.headerType == HEADER_2 && out.contextFlag && out.hops == 3 &&
                memcmp(out.transportId, id.identityHash, 16) == 0 && memcmp(out.destHash, rDest, 16) == 0,
                "relayed as this transport, hops + 1, ratchet flag kept");
            chk(out.dataLen == dl && memcmp(out.data, data, dl) == 0, "relayed announce data unchanged (trailer intact)");
            RNSIdentity::AnnounceInfo info;
            chk(RNSIdentity::inspectAnnounce(out.destHash, out.data, out.dataLen, out.contextFlag, &info) &&
                info.appDataLen == al && RNSStamp::strippedLength(info.appData, info.appDataLen) == plainAppLen,
                "relayed copy still verifies; trailer strips to the 64-byte LXMF app data");
        }

        // Cached exactly as received, and usable to answer a path request.
        int cached = -1;
        for (int i = 0; i < ANNOUNCE_CACHE_MAX; i++)
            if (transport.announceCache[i].active && memcmp(transport.announceCache[i].destHash, rDest, 16) == 0) { cached = i; break; }
        chk(cached >= 0, "announce cached");
        if (cached >= 0) {
            chk(transport.announceCache[cached].rawLen == rl && memcmp(transport.announceCache[cached].raw, raw, rl) == 0,
                "cached bytes identical to what was received");
            for (int i = 0; i < ANNOUNCE_QUEUE_MAX; i++) transport.announceQueue[i].pending = false;
            chk(transport.queueCachedAnnounces(1, rDest) == 1, "path request for it is answered from the cache");
        }

        // An unstamped announce from an older node is still relayed and cached.
        static uint8_t old[RNS_MTU];
        uint8_t oDest[16]; memcpy(oDest, rDest, 16);
        uint16_t ol = RNSTransport::buildAnnounce(remote, oDest, lx.nameHash, blob, nameApp, 16, nullptr, old, RNS_MTU);
        for (int i = 0; i < ANNOUNCE_QUEUE_MAX; i++) transport.announceQueue[i].pending = false;
        transport.ingestPacket(old, ol);
        bool anyQueued = false;
        for (int i = 0; i < ANNOUNCE_QUEUE_MAX; i++) anyQueued |= transport.announceQueue[i].pending;
        chk(transport.stats.announces == 2 && anyQueued, "unstamped announce still accepted and relayed");
    }

    // ── Optional: one real 25-bit search, timed ───────────
    if (fullSearch) {
        printf("-- full search (2^25 = 33.5M tries on average)\n");
        static RNSStamp s; s.begin(&id);
        clock_t t0 = clock();
        int8_t found = -1; uint32_t now = 0;
        while (found < 0) found = s.loop(now += 1, false);
        double sec = (double)(clock() - t0) / CLOCKS_PER_SEC;
        const RNSStamp::SlotState& f = s.slots[found];
        printf("  found after %u tries, %.1f s host CPU (%.0f tries/s)\n  stamp ", f.tries, sec, f.tries / (sec > 0 ? sec : 1));
        for (int i = 0; i < 14; i++) printf("%02x", f.stamp[i]); printf("\n");
        chk(found == RNSStamp::SLOT_LXMF, "lxmf.delivery found first");
        chk(RNSStamp::stampValid(f.material, f.stamp, RNS_STAMP_COST), "found stamp is valid at 25 bits");
        chk(s.lookup(f.destHash) != nullptr, "found stamp is served by lookup");
    }

    printf("\n%d passed, %d failed\n", ok, bad);
    return bad ? 1 : 0;
}
