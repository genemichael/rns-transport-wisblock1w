/**
 * @file RNSStamp.h
 * @brief RNS 1.6 network stamps: proof-of-work on this node's own announces.
 *
 * RNS 1.6.2 drops any announce that does not carry a valid stamp. Relayed
 * announces already carry their originator's stamp and pass through
 * untouched; this module covers the announces this node ORIGINATES
 * (lxmf.delivery and, with `discovery on`, rnstransport.discovery.interface).
 *
 * This is NOT the stamp in RNSDiscovery.h. That one is an LXStamper stamp
 * over the map descriptor (HKDF workblock, 16 bits, 32 bytes, inside the
 * app data) and is checked by the map listener. This one is checked by the
 * transport core of every RNS 1.6 node for every announce. A discovery
 * announce needs both.
 *
 * Wire format: 18 bytes appended to the app data (they ARE the app data
 * when there is none), covered by the announce signature:
 *
 *   [0xC1 marker][0x00 flags][stamp 14 B][link request cost 2 B = 00 00]
 *
 * Link cost is little-endian 8.8 fixed point; zero = link requests need no
 * stamp (RatTunnel accepts no links). The top bit of the last byte is clear.
 *
 * Stamp:
 *   material = destination_hash (16) + public_key (64) + name_hash (10)
 *   valid    = SHA256(material + stamp) has >= RNS_STAMP_COST leading zero bits
 *
 * No HKDF workblock and no pre-hash. Nothing in the material changes
 * between announces, so one stamp per destination lasts as long as the
 * identity does. The search keeps a SHA-256 state after the 90 material
 * bytes and copies it per try, so each try is one compression (90 + 14 +
 * padding fits the second block). 2^25 = 33.5 million tries on average,
 * run in slices from loop().
 *
 * Depends on the identity only, not on the transport.
 */
#pragma once
#include "RNSConfig.h"
#include "RNSIdentity.h"
#include <string.h>

#ifndef NATIVE_TEST
#include <Arduino.h>
#include <SHA256.h>
#include "RNSEntropy.h"
#endif

#define RNS_STAMP_LEN            14
#define RNS_STAMP_TRAILER_LEN    18
#define RNS_STAMP_MARKER         0xC1
#define RNS_STAMP_FLAGS          0x00
#define RNS_STAMP_MATERIAL_LEN   (RNS_ADDR_LEN + RNS_KEYSIZE + RNS_NAME_HASH_LEN)   // 90
#define RNS_STAMP_DISCOVERY_APP_NAME "rnstransport.discovery.interface"

class RNSStamp {
public:
    enum Slot : uint8_t { SLOT_LXMF = 0, SLOT_DISCOVERY = 1, SLOT_COUNT = 2 };

    struct SlotState {
        const char* appName = nullptr;
        uint8_t  destHash[RNS_ADDR_LEN] = {0};
        uint8_t  nameHash[RNS_NAME_HASH_LEN] = {0};
        uint8_t  material[RNS_STAMP_MATERIAL_LEN] = {0};
        uint8_t  stamp[RNS_STAMP_LEN] = {0};
        bool     wanted    = false;   ///< search for it when not ready
        bool     ready     = false;   ///< stamp[] is valid for material[]
        bool     searching = false;
        uint32_t tries     = 0;       ///< this search, or the search that found it
        uint32_t seconds   = 0;       ///< seconds the finished search took
        uint32_t startedAt = 0;       ///< millis() when this search started
    };

    SlotState slots[SLOT_COUNT];

    /**
     * Compute both destinations' hashes and stamp material from the
     * identity. Clears every stamp; call adopt() afterwards for stored ones.
     * lxmf.delivery is always wanted; discovery follows setWanted().
     */
    void begin(const RNSIdentity* id) {
        identity = id;
        active = -1;
        slots[SLOT_LXMF].appName      = RNS_TRANSPORT_DEST_NAME;
        slots[SLOT_DISCOVERY].appName = RNS_STAMP_DISCOVERY_APP_NAME;
        uint8_t pub[RNS_KEYSIZE];
        identity->getPublicKey(pub);
        for (uint8_t i = 0; i < SLOT_COUNT; i++) {
            SlotState& s = slots[i];
            RNSIdentity::computeDestHash(s.appName, pub, s.destHash);
            SHA256 sha; sha.reset(); sha.update(s.appName, strlen(s.appName));
            uint8_t full[32]; sha.finalize(full, 32);
            memcpy(s.nameHash, full, RNS_NAME_HASH_LEN);
            buildMaterial(s.destHash, pub, s.nameHash, s.material);
            memset(s.stamp, 0, RNS_STAMP_LEN);
            s.ready = false; s.searching = false;
            s.tries = 0; s.seconds = 0; s.startedAt = 0;
        }
        slots[SLOT_LXMF].wanted = true;
        ready_ = true;
    }

    void setWanted(Slot slot, bool wanted) {
        if (slot >= SLOT_COUNT) return;
        slots[slot].wanted = wanted;
        if (!wanted && active == (int8_t)slot) {      // discovery switched off mid-search
            slots[slot].searching = false;
            active = -1;
        }
    }

    /**
     * Take a stored stamp. Accepted only if destHash is one of this
     * identity's destinations AND the stamp is valid for it, so a file
     * from before `identity regen` is discarded entry by entry.
     */
    bool adopt(const uint8_t destHash[RNS_ADDR_LEN], const uint8_t stamp[RNS_STAMP_LEN],
               uint32_t tries = 0, uint32_t seconds = 0) {
        if (!ready_) return false;
        for (uint8_t i = 0; i < SLOT_COUNT; i++) {
            SlotState& s = slots[i];
            if (memcmp(s.destHash, destHash, RNS_ADDR_LEN) != 0) continue;
            if (!stampValid(s.material, stamp, RNS_STAMP_COST)) return false;
            memcpy(s.stamp, stamp, RNS_STAMP_LEN);
            s.ready = true; s.searching = false;
            s.tries = tries; s.seconds = seconds;
            if (active == (int8_t)i) active = -1;
            return true;
        }
        return false;
    }

    /** Stamp for one of our destinations, or nullptr while there is none. */
    const uint8_t* lookup(const uint8_t destHash[RNS_ADDR_LEN]) const {
        if (!ready_ || !destHash) return nullptr;
        for (uint8_t i = 0; i < SLOT_COUNT; i++) {
            if (slots[i].ready && memcmp(slots[i].destHash, destHash, RNS_ADDR_LEN) == 0)
                return slots[i].stamp;
        }
        return nullptr;
    }

    bool anySearching() const { return active >= 0; }
    int8_t activeSlot() const { return active; }

    /**
     * Call every loop() pass. One slot at a time, lxmf.delivery first.
     * @param paused  true while something else owns the CPU budget
     *                (the discovery descriptor stamp search).
     * @return the slot whose stamp was just found (caller saves and
     *         announces), or -1.
     */
    int8_t loop(uint32_t now, bool paused = false) {
        if (!ready_) return -1;
        if (active < 0) {
            for (uint8_t i = 0; i < SLOT_COUNT; i++) {
                if (slots[i].wanted && !slots[i].ready) { startSearch(i, now); break; }
            }
            if (active < 0) return -1;
        }
        if (paused) return -1;
        return searchSlice(now, RNS_STAMP_TRIES_PER_SLICE) ? lastFound : -1;
    }

    /** Run up to `tries` attempts on the active slot. True when found. */
    bool searchSlice(uint32_t now, uint32_t tries) {
        if (active < 0) return false;
        SlotState& s = slots[active];
        uint8_t digest[32];
        for (uint32_t i = 0; i < tries; i++) {
            candidate[10] = (uint8_t)counter;
            candidate[11] = (uint8_t)(counter >> 8);
            candidate[12] = (uint8_t)(counter >> 16);
            candidate[13] = (uint8_t)(counter >> 24);
            if (++counter == 0) reseed();          // 2^32 tries on one prefix: take a new one
            SHA256 h = midstate;                   // copy: one compression per try
            h.update(candidate, RNS_STAMP_LEN);
            h.finalize(digest, 32);
            s.tries++;
            if (leadingZeroBits(digest) >= RNS_STAMP_COST) {
                memcpy(s.stamp, candidate, RNS_STAMP_LEN);
                s.ready = true; s.searching = false;
                s.seconds = (now - s.startedAt) / 1000UL;
                lastFound = active;
                active = -1;
                return true;
            }
        }
        return false;
    }

    // ── Pure helpers (also used by the transport and the host tests) ──

    static void buildMaterial(const uint8_t destHash[RNS_ADDR_LEN],
                              const uint8_t publicKey[RNS_KEYSIZE],
                              const uint8_t nameHash[RNS_NAME_HASH_LEN],
                              uint8_t out[RNS_STAMP_MATERIAL_LEN]) {
        memcpy(out, destHash, RNS_ADDR_LEN);
        memcpy(out + RNS_ADDR_LEN, publicKey, RNS_KEYSIZE);
        memcpy(out + RNS_ADDR_LEN + RNS_KEYSIZE, nameHash, RNS_NAME_HASH_LEN);
    }

    static uint16_t leadingZeroBits(const uint8_t digest[32]) {
        uint16_t bits = 0;
        for (uint8_t i = 0; i < 32; i++) {
            uint8_t b = digest[i];
            if (b == 0) { bits += 8; continue; }
            while ((b & 0x80) == 0) { bits++; b <<= 1; }
            break;
        }
        return bits;
    }

    static uint16_t stampValue(const uint8_t material[RNS_STAMP_MATERIAL_LEN],
                               const uint8_t stamp[RNS_STAMP_LEN]) {
        SHA256 sha; sha.reset();
        sha.update(material, RNS_STAMP_MATERIAL_LEN);
        sha.update(stamp, RNS_STAMP_LEN);
        uint8_t digest[32]; sha.finalize(digest, 32);
        return leadingZeroBits(digest);
    }

    static bool stampValid(const uint8_t material[RNS_STAMP_MATERIAL_LEN],
                           const uint8_t stamp[RNS_STAMP_LEN], uint8_t cost) {
        return stampValue(material, stamp) >= cost;
    }

    /** Write the 18-byte trailer at `out`. */
    static void writeTrailer(const uint8_t stamp[RNS_STAMP_LEN], uint8_t out[RNS_STAMP_TRAILER_LEN]) {
        out[0] = RNS_STAMP_MARKER;
        out[1] = RNS_STAMP_FLAGS;
        memcpy(out + 2, stamp, RNS_STAMP_LEN);
        out[16] = 0x00;                 // link request cost, LE 8.8 fixed point:
        out[17] = 0x00;                 // 0.0 = no stamp needed; top bit stays clear
    }

    /** True when app data ends in a stamp trailer. */
    static bool hasTrailer(const uint8_t* app, uint16_t len) {
        return app && len >= RNS_STAMP_TRAILER_LEN &&
               app[len - RNS_STAMP_TRAILER_LEN]     == RNS_STAMP_MARKER &&
               app[len - RNS_STAMP_TRAILER_LEN + 1] == RNS_STAMP_FLAGS &&
               (app[len - 1] & 0x80) == 0;
    }

    /**
     * Length of the app data without its stamp trailer (unchanged when
     * there is none). Only the caller's view changes; the bytes are not
     * touched. Call after the signature check, which covers the trailer.
     */
    static uint16_t strippedLength(const uint8_t* app, uint16_t len) {
        return hasTrailer(app, len) ? (uint16_t)(len - RNS_STAMP_TRAILER_LEN) : len;
    }

private:
    const RNSIdentity* identity = nullptr;
    bool     ready_    = false;
    int8_t   active    = -1;
    int8_t   lastFound = -1;
    SHA256   midstate;                          ///< state after the 90 material bytes
    uint8_t  candidate[RNS_STAMP_LEN] = {0};    ///< 10 random bytes + 32-bit counter
    uint32_t counter   = 0;

    void reseed() {
#ifndef NATIVE_TEST
        RNSEntropy::randomBytes(candidate, 10);
#else
        for (uint8_t i = 0; i < 10; i++) candidate[i] = (uint8_t)random(0, 256);
#endif
        counter = 0;
    }

    void startSearch(uint8_t slot, uint32_t now) {
        SlotState& s = slots[slot];
        midstate.reset();
        midstate.update(s.material, RNS_STAMP_MATERIAL_LEN);
        reseed();
        s.tries = 0; s.seconds = 0; s.startedAt = now; s.searching = true;
        active = (int8_t)slot;
    }
};
