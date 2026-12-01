#import <Foundation/Foundation.h>
#import <CommonCrypto/CommonDigest.h>
#import <CoreFoundation/CoreFoundation.h>
#import <libkern/OSCacheControl.h>
#import <mach/mach.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <os/lock.h>
#import <sys/socket.h>
#import <sys/mman.h>
#import <arpa/inet.h>
#import <stdatomic.h>
#import <stdint.h>
#import <string.h>
#import "fishhook.h"

// DIAG_002 validates the code at every hook site. Sideloading may rewrite
// LC_UUID, so UUID is informational; these instruction signatures are the
// required build guard before any internal RVA hook is installed.
static const char *const kDiagBuild = "DIAG_003_RSA_KEY_ROS_IOS_2022";
static const uint8_t kExpectedClientUUID[16] = {
    0x43, 0x17, 0x78, 0x11, 0x76, 0x7c, 0x31, 0x59,
    0x82, 0x00, 0xee, 0xc0, 0x13, 0xa1, 0x13, 0x98
};

static const uintptr_t kLoginHandlerOnLoginReplyRVA = 0x008a83f8;
static const uintptr_t kEncryptionFilterInitKeyStringRVA = 0x0091c2e0;
static const uintptr_t kEncryptionFilterInitKeyRawRVA = 0x0091c448;
// PublicKeyCipher::setKey(const std::string &) in the matching 2022 client.
static const uintptr_t kPublicKeyCipherSetKeyRVA = 0x00927a20;
static const uint8_t kLoginReplyPrologue[] = {
    0xff, 0x83, 0x03, 0xd1, 0xfa, 0x67, 0x09, 0xa9,
    0xf8, 0x5f, 0x0a, 0xa9, 0xf6, 0x57, 0x0b, 0xa9
};
static const uint8_t kInitKeyStringPrologue[] = {
    0xff, 0x43, 0x01, 0xd1, 0xf8, 0x5f, 0x01, 0xa9,
    0xf6, 0x57, 0x02, 0xa9, 0xf4, 0x4f, 0x03, 0xa9,
    0xfd, 0x7b, 0x04, 0xa9, 0xfd, 0x03, 0x01, 0x91
};
static const uint8_t kInitKeyRawPrologue[] = {
    0xff, 0x43, 0x01, 0xd1, 0xf8, 0x5f, 0x01, 0xa9,
    0xf6, 0x57, 0x02, 0xa9, 0xf4, 0x4f, 0x03, 0xa9,
    0xfd, 0x7b, 0x04, 0xa9, 0xfd, 0x03, 0x01, 0x91,
    0x1f, 0x08, 0x00, 0xb9
};
static const uint8_t kPublicKeySetKeyPrologue[] = {
    0xff, 0x03, 0x01, 0xd1, 0xf6, 0x57, 0x01, 0xa9,
    0xf4, 0x4f, 0x02, 0xa9, 0xfd, 0x7b, 0x03, 0xa9
};
static const size_t kArm64PatchSize = 16;

static os_unfair_lock gFileLock = OS_UNFAIR_LOCK_INIT;
static os_unfair_lock gRxLock = OS_UNFAIR_LOCK_INIT;
static NSString *gDiagPath;
static struct {
    size_t datagramLength;
    size_t mercuryPayloadLength;
    uint32_t replyID;
    uint8_t status;
    CFAbsoluteTime receivedAt;
    BOOL valid;
} gLastLoginReply;

static ssize_t (*gOriginalRecvfrom)(int, void *, size_t, int, struct sockaddr *, socklen_t *);
static void (*gOriginalOnLoginReply)(void *, void *);
static void (*gOriginalInitKeyString)(void *, const void *);
static void (*gOriginalInitKeyRaw)(void *, uint32_t, const void *);
static BOOL (*gOriginalPublicKeySetKey)(void *, const void *);

static void diagWrite(NSString *message) {
    @autoreleasepool {
        if (!gDiagPath) {
            NSArray<NSString *> *dirs = NSSearchPathForDirectoriesInDomains(
                NSDocumentDirectory, NSUserDomainMask, YES);
            NSString *documents = dirs.firstObject ?: NSHomeDirectory();
            gDiagPath = [documents stringByAppendingPathComponent:@"client_diag.log"];
        }
        NSString *line = [NSString stringWithFormat:@"[%@] %@\n", [NSDate date], message ?: @""];
        NSData *bytes = [line dataUsingEncoding:NSUTF8StringEncoding];
        os_unfair_lock_lock(&gFileLock);
        if (![[NSFileManager defaultManager] fileExistsAtPath:gDiagPath]) {
            [[NSFileManager defaultManager] createFileAtPath:gDiagPath contents:nil attributes:nil];
        }
        NSFileHandle *file = [NSFileHandle fileHandleForWritingAtPath:gDiagPath];
        if (file) {
            @try {
                [file seekToEndOfFile];
                [file writeData:bytes];
                [file closeFile];
            } @catch (__unused NSException *exception) {
                [file closeFile];
            }
        }
        os_unfair_lock_unlock(&gFileLock);
    }
}

static NSString *hexBytes(const uint8_t *bytes, size_t length) {
    if (!bytes || !length) return @"";
    NSMutableString *out = [NSMutableString stringWithCapacity:length * 2];
    for (size_t i = 0; i < length; ++i) [out appendFormat:@"%02x", bytes[i]];
    return out;
}

static NSString *keyFingerprint(const void *key, uint32_t length) {
    if (!key || length < 4 || length > 56) return @"unavailable";
    uint8_t digest[CC_SHA256_DIGEST_LENGTH] = {0};
    if (!CC_SHA256(key, (CC_LONG)length, digest)) return @"sha256-failed";
    return hexBytes(digest, 6); // Same 12-hex-character prefix used by LoginApp.
}

static const struct mach_header_64 *findMainExecutableHeader(void) {
    uint32_t imageCount = _dyld_image_count();
    for (uint32_t index = 0; index < imageCount; ++index) {
        const struct mach_header *candidate = _dyld_get_image_header(index);
        if (candidate && candidate->magic == MH_MAGIC_64 &&
            candidate->filetype == MH_EXECUTE) {
            return (const struct mach_header_64 *)candidate;
        }
    }
    return NULL;
}

static BOOL clientUUIDMatches(const struct mach_header_64 *header) {
    if (!header || header->magic != MH_MAGIC_64 || header->filetype != MH_EXECUTE) return NO;
    const uint8_t *cursor = (const uint8_t *)(header + 1);
    const uint8_t *end = cursor + header->sizeofcmds;
    for (uint32_t i = 0; i < header->ncmds && cursor + sizeof(struct load_command) <= end; ++i) {
        const struct load_command *cmd = (const struct load_command *)cursor;
        if (cmd->cmdsize < sizeof(struct load_command) || cursor + cmd->cmdsize > end) return NO;
        if (cmd->cmd == LC_UUID && cmd->cmdsize >= sizeof(struct uuid_command)) {
            const struct uuid_command *uuid = (const struct uuid_command *)cmd;
            return memcmp(uuid->uuid, kExpectedClientUUID, sizeof(kExpectedClientUUID)) == 0;
        }
        cursor += cmd->cmdsize;
    }
    return NO;
}

static BOOL hookPrologueMatches(const struct mach_header_64 *header,
                                uintptr_t rva,
                                const uint8_t *expected,
                                size_t expectedLength) {
    if (!header || !expected || expectedLength == 0 ||
        (uintptr_t)header > UINTPTR_MAX - rva) return NO;
    const uint8_t *target = (const uint8_t *)((uintptr_t)header + rva);
    return memcmp(target, expected, expectedLength) == 0;
}

static void writeAbsoluteBranch(uint8_t out[kArm64PatchSize], uintptr_t destination) {
    // ldr x17, #8 ; br x17 ; .quad destination
    const uint32_t ldrX17Literal = 0x58000051;
    const uint32_t brX17 = 0xd61f0220;
    memcpy(out, &ldrX17Literal, sizeof(ldrX17Literal));
    memcpy(out + 4, &brX17, sizeof(brX17));
    memcpy(out + 8, &destination, sizeof(destination));
}

static void *installArm64InlineHook(void *target, void *replacement, const char *name) {
    if (!target || !replacement) return NULL;
    vm_address_t trampoline = 0;
    kern_return_t kr = vm_allocate(mach_task_self(), &trampoline, vm_page_size, VM_FLAGS_ANYWHERE);
    if (kr != KERN_SUCCESS) {
        diagWrite([NSString stringWithFormat:@"hook %s: trampoline allocation failed (%d)", name, kr]);
        return NULL;
    }

    uint8_t *trampolineBytes = (uint8_t *)(uintptr_t)trampoline;
    memcpy(trampolineBytes, target, kArm64PatchSize);
    uint8_t returnBranch[kArm64PatchSize];
    writeAbsoluteBranch(returnBranch, (uintptr_t)target + kArm64PatchSize);
    memcpy(trampolineBytes + kArm64PatchSize, returnBranch, sizeof(returnBranch));
    sys_icache_invalidate(trampolineBytes, kArm64PatchSize * 2);
    kr = vm_protect(mach_task_self(), trampoline, vm_page_size, FALSE,
                    VM_PROT_READ | VM_PROT_EXECUTE);
    if (kr != KERN_SUCCESS) {
        vm_deallocate(mach_task_self(), trampoline, vm_page_size);
        diagWrite([NSString stringWithFormat:@"hook %s: executable trampoline protection failed (%d)", name, kr]);
        return NULL;
    }

    uintptr_t pageSize = vm_page_size;
    uintptr_t targetPage = (uintptr_t)target & ~(pageSize - 1);
    uintptr_t patchEnd = ((uintptr_t)target + kArm64PatchSize + pageSize - 1) & ~(pageSize - 1);
    vm_size_t protectLength = (vm_size_t)(patchEnd - targetPage);
    kr = vm_protect(mach_task_self(), targetPage, protectLength, FALSE,
                    VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
    if (kr != KERN_SUCCESS) {
        vm_deallocate(mach_task_self(), trampoline, vm_page_size);
        diagWrite([NSString stringWithFormat:@"hook %s: target page not writable (%d); hook skipped", name, kr]);
        return NULL;
    }

    uint8_t branch[kArm64PatchSize];
    writeAbsoluteBranch(branch, (uintptr_t)replacement);
    memcpy(target, branch, sizeof(branch));
    sys_icache_invalidate(target, sizeof(branch));
    kr = vm_protect(mach_task_self(), targetPage, protectLength, FALSE,
                    VM_PROT_READ | VM_PROT_EXECUTE);
    if (kr != KERN_SUCCESS) {
        diagWrite([NSString stringWithFormat:@"hook %s: patched but RX restore failed (%d)", name, kr]);
    } else {
        diagWrite([NSString stringWithFormat:@"hook %s: installed at RVA 0x%lx", name,
                   (unsigned long)((uintptr_t)target - (uintptr_t)_dyld_get_image_header(0))]);
    }
    return (void *)(uintptr_t)trampoline;
}

static ssize_t diagRecvfrom(int fd, void *buffer, size_t length, int flags,
                            struct sockaddr *address, socklen_t *addressLength) {
    ssize_t received = gOriginalRecvfrom
        ? gOriginalRecvfrom(fd, buffer, length, flags, address, addressLength)
        : -1;
    if (received >= 12 && address && address->sa_family == AF_INET) {
        const struct sockaddr_in *peer = (const struct sockaddr_in *)address;
        if (ntohs(peer->sin_port) == 20013) {
            const uint8_t *packet = (const uint8_t *)buffer;
            uint32_t replyID = 0;
            uint8_t status = 0xff;
            if (received >= 12 && packet[2] == 0xff) {
                memcpy(&replyID, packet + 7, sizeof(replyID));
                status = packet[11];
            }
            size_t appPayloadLength = received >= 11 ? (size_t)received - 11 : 0;
            os_unfair_lock_lock(&gRxLock);
            gLastLoginReply.datagramLength = (size_t)received;
            gLastLoginReply.mercuryPayloadLength = appPayloadLength;
            gLastLoginReply.replyID = replyID;
            gLastLoginReply.status = status;
            gLastLoginReply.receivedAt = CFAbsoluteTimeGetCurrent();
            gLastLoginReply.valid = YES;
            os_unfair_lock_unlock(&gRxLock);
            diagWrite([NSString stringWithFormat:
                @"LoginApp RX udp_len=%zd mercury_payload_len=%zu status=0x%02x replyID=0x%08x",
                received, appPayloadLength, status, replyID]);
        }
    }
    return received;
}

static void diagOnLoginReply(void *self, void *stream) {
    @autoreleasepool {
    if (gOriginalOnLoginReply) gOriginalOnLoginReply(self, stream);

    uint8_t status = 0xff;
    uint8_t addressPrefix[8] = {0};
    if (self) {
        const uint8_t *object = (const uint8_t *)self;
        memcpy(&status, object + 0x65, sizeof(status));
        // The disassembly copies 0x14 reply-record bytes to this+0x50.
        // Log only bytes 0..7 (family/port/address candidate); bytes at 8+
        // can overlap the protocol session key and are intentionally omitted.
        memcpy(addressPrefix, object + 0x50, sizeof(addressPrefix));
    }

    struct {
        size_t datagramLength;
        size_t mercuryPayloadLength;
        uint32_t replyID;
        uint8_t wireStatus;
        CFAbsoluteTime receivedAt;
        BOOL valid;
    } rx;
    os_unfair_lock_lock(&gRxLock);
    rx.datagramLength = gLastLoginReply.datagramLength;
    rx.mercuryPayloadLength = gLastLoginReply.mercuryPayloadLength;
    rx.replyID = gLastLoginReply.replyID;
    rx.wireStatus = gLastLoginReply.status;
    rx.receivedAt = gLastLoginReply.receivedAt;
    rx.valid = gLastLoginReply.valid;
    gLastLoginReply.valid = NO;
    os_unfair_lock_unlock(&gRxLock);

    uint16_t family = 0;
    memcpy(&family, addressPrefix, sizeof(family));
    uint16_t port = (uint16_t)(((uint16_t)addressPrefix[2] << 8) | addressPrefix[3]);
    char parsedIP[INET_ADDRSTRLEN] = "unavailable";
    inet_ntop(AF_INET, addressPrefix + 4, parsedIP, sizeof(parsedIP));
    double ageMs = rx.valid ? (CFAbsoluteTimeGetCurrent() - rx.receivedAt) * 1000.0 : -1.0;
    diagWrite([NSString stringWithFormat:
        @"LoginHandler::onLoginReply parsed_status=0x%02x wire_status=0x%02x udp_len=%zu mercury_payload_len=%zu replyID=0x%08x address_prefix=%@ family_le=%u port_be=%u ip=%s rx_age_ms=%.1f",
        status, rx.valid ? rx.wireStatus : 0xff,
        rx.valid ? rx.datagramLength : 0,
        rx.valid ? rx.mercuryPayloadLength : 0,
        rx.valid ? rx.replyID : 0,
        hexBytes(addressPrefix, sizeof(addressPrefix)), family, port, parsedIP, ageMs]);
    }
}

static void diagInitKeyRaw(void *self, uint32_t keyLength, const void *key) {
    @autoreleasepool {
    NSString *fingerprint = keyFingerprint(key, keyLength);
    diagWrite([NSString stringWithFormat:@"EncryptionFilter::initKey kind=raw length=%u sha256=%@",
               keyLength, fingerprint]);
    if (gOriginalInitKeyRaw) gOriginalInitKeyRaw(self, keyLength, key);
    }
}

static void diagInitKeyString(void *self, const void *stringObject) {
    @autoreleasepool {
    const uint8_t *object = (const uint8_t *)stringObject;
    uint32_t keyLength = 0;
    const void *key = NULL;
    if (object) {
        int8_t marker = 0;
        memcpy(&marker, object + 0x17, sizeof(marker));
        if (marker < 0) {
            memcpy(&keyLength, object + 8, sizeof(keyLength));
            memcpy(&key, object + 0x10, sizeof(key));
        } else {
            keyLength = (uint8_t)marker;
            key = object;
        }
    }
    NSString *fingerprint = keyFingerprint(key, keyLength);
    diagWrite([NSString stringWithFormat:@"EncryptionFilter::initKey kind=string length=%u sha256=%@",
               keyLength, fingerprint]);
    if (gOriginalInitKeyString) gOriginalInitKeyString(self, stringObject);
    }
}

static BOOL diagPublicKeySetKey(void *self, const void *stringObject) {
    @autoreleasepool {
        const uint8_t *object = (const uint8_t *)stringObject;
        const uint8_t *keyBytes = NULL;
        size_t keyLength = 0;
        if (object) {
            int8_t marker = 0;
            memcpy(&marker, object + 0x17, sizeof(marker));
            if (marker < 0) {
                // The inspected ARM64 setKey body loads the long-string data
                // pointer from object[0] and its byte length from object[8].
                memcpy(&keyBytes, object, sizeof(keyBytes));
                memcpy(&keyLength, object + 8, sizeof(keyLength));
            } else {
                keyLength = (uint8_t)marker;
                keyBytes = object;
            }
        }

        if (keyBytes && keyLength > 0 && keyLength <= 1024) {
            uint8_t digest[CC_SHA256_DIGEST_LENGTH] = {0};
            CC_SHA256(keyBytes, (CC_LONG)keyLength, digest);
            diagWrite([NSString stringWithFormat:
                @"PublicKeyCipher::setKey input length=%zu sha256=%@ bytes_hex=%@",
                keyLength, hexBytes(digest, sizeof(digest)), hexBytes(keyBytes, keyLength)]);
        } else {
            diagWrite([NSString stringWithFormat:
                @"PublicKeyCipher::setKey input unavailable length=%zu object_prefix=%@",
                keyLength, object ? hexBytes(object, 24) : @"null"]);
        }

        BOOL result = gOriginalPublicKeySetKey
            ? gOriginalPublicKeySetKey(self, stringObject) : NO;
        diagWrite([NSString stringWithFormat:
            @"PublicKeyCipher::setKey result=%d", result ? 1 : 0]);
        return result;
    }
}

static BOOL installBinaryHooks(void) {
    const struct mach_header_64 *header = findMainExecutableHeader();
    if (!header) {
        diagWrite(@"main executable image not found; internal RVA hooks skipped");
        return NO;
    }

    BOOL uuidMatches = clientUUIDMatches(header);
    BOOL loginReplyMatches = hookPrologueMatches(
        header, kLoginHandlerOnLoginReplyRVA,
        kLoginReplyPrologue, sizeof(kLoginReplyPrologue));
    BOOL initStringMatches = hookPrologueMatches(
        header, kEncryptionFilterInitKeyStringRVA,
        kInitKeyStringPrologue, sizeof(kInitKeyStringPrologue));
    BOOL initRawMatches = hookPrologueMatches(
        header, kEncryptionFilterInitKeyRawRVA,
        kInitKeyRawPrologue, sizeof(kInitKeyRawPrologue));
    BOOL publicKeySetMatches = hookPrologueMatches(
        header, kPublicKeyCipherSetKeyRVA,
        kPublicKeySetKeyPrologue, sizeof(kPublicKeySetKeyPrologue));
    if (!loginReplyMatches || !initStringMatches || !initRawMatches || !publicKeySetMatches) {
        diagWrite([NSString stringWithFormat:
            @"internal hooks skipped: code signature mismatch uuid_match=%d login_reply=%d init_string=%d init_raw=%d public_key_set=%d",
            uuidMatches, loginReplyMatches, initStringMatches, initRawMatches, publicKeySetMatches]);
        return NO;
    }
    if (!uuidMatches) {
        diagWrite(@"LC_UUID differs; exact hook-site instruction signatures match, using validated RVA fallback");
    }

    uintptr_t imageBase = (uintptr_t)header;
    gOriginalOnLoginReply = installArm64InlineHook(
        (void *)(imageBase + kLoginHandlerOnLoginReplyRVA), (void *)diagOnLoginReply,
        "LoginHandler::onLoginReply");
    gOriginalInitKeyString = installArm64InlineHook(
        (void *)(imageBase + kEncryptionFilterInitKeyStringRVA), (void *)diagInitKeyString,
        "EncryptionFilter::initKey(string)");
    gOriginalInitKeyRaw = installArm64InlineHook(
        (void *)(imageBase + kEncryptionFilterInitKeyRawRVA), (void *)diagInitKeyRaw,
        "EncryptionFilter::initKey(raw)");
    gOriginalPublicKeySetKey = installArm64InlineHook(
        (void *)(imageBase + kPublicKeyCipherSetKeyRVA), (void *)diagPublicKeySetKey,
        "PublicKeyCipher::setKey");
    return gOriginalOnLoginReply || gOriginalInitKeyString || gOriginalInitKeyRaw ||
        gOriginalPublicKeySetKey;
}

__attribute__((constructor))
static void initialize_debug_hook(void) {
    @autoreleasepool {
        diagWrite([NSString stringWithFormat:@"%@ loaded; output=%@", kDiagBuild,
                   [[NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject]
                    stringByAppendingPathComponent:@"client_diag.log"] ?: @"Documents/client_diag.log"]);
        struct rebinding rebinding = {
            .name = "recvfrom",
            .replacement = (void *)diagRecvfrom,
            .replaced = (void **)&gOriginalRecvfrom
        };
        rebind_symbols(&rebinding, 1);
        diagWrite([NSString stringWithFormat:@"recvfrom hook %@", gOriginalRecvfrom ? @"armed" : @"unavailable"]);
        installBinaryHooks();
    }
}
