//
//  Bootstrapper.m
//  Dopamine
//
//  Created by Lars Fröder on 09.01.24.
//

#import "DOBootstrapper.h"
#import "DOBootstrapper+zstd.h"
#import "DOEnvironmentManager.h"
#import "DOUIManager.h"
#import <libjailbreak/info.h>
#import <libjailbreak/util.h>
#import <libjailbreak/jbclient_xpc.h>
#import <libjailbreak/signatures.h>
#import <libjailbreak/trustcache.h>
#import <CommonCrypto/CommonDigest.h>
#import <sys/mount.h>
#import <sys/mman.h>
#import <dlfcn.h>
#import <sys/stat.h>
#import <sys/mount.h>
#import <errno.h>
#import <CoreServices/LSApplicationProxy.h>
#import <fcntl.h>
#import <stdio.h>
#import <stdlib.h>
#import <string.h>
#import <unistd.h>
#import <spawn.h>
#import <signal.h>
#import <sys/wait.h>
#import <sys/select.h>

extern char **environ;
#import "NSString+Version.h"

#define LIBKRW_DOPAMINE_BUNDLED_VERSION @"2.0.3"
#define LIBROOT_DOPAMINE_BUNDLED_VERSION @"1.0.1"
#define BASEBIN_LINK_BUNDLED_VERSION @"1.0.0"
#define LAUNCHCTL_BUNDLED_VERSION @"1:1.2.0"

static NSDictionary *bundled_packages(void)
{
    return @{
        @"libkrw0-dopamine" : LIBKRW_DOPAMINE_BUNDLED_VERSION,
        @"libroot-dopamine" : LIBROOT_DOPAMINE_BUNDLED_VERSION,
        @"dopamine-basebin-link" : BASEBIN_LINK_BUNDLED_VERSION,
        @"launchctl" : LAUNCHCTL_BUNDLED_VERSION,
    };
}

static int set_sileo_file_permissions(const char *path, mode_t mode)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return -1;
    struct stat st;
    int result = fstat(fd, &st);
    if (result == 0 && !S_ISREG(st.st_mode)) {
        errno = EINVAL;
        result = -1;
    }
    if (result == 0) result = fchown(fd, 0, 0);
    // chown clears setuid, so mode must be applied after ownership.
    if (result == 0) result = fchmod(fd, mode);
    if (result == 0) result = fstat(fd, &st);
    if (result == 0 && (st.st_uid != 0 || st.st_gid != 0 || (st.st_mode & 07777) != mode)) {
        errno = EPERM;
        result = -1;
    }
    int savedErrno = errno;
    close(fd);
    errno = savedErrno;
    return result;
}


static int run_command_capture(const char *binary, char *const argv[], int timeoutSeconds, NSString **outputOut)
{
    int fds[2];
    if (pipe(fds) != 0) return -errno;

    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_adddup2(&actions, fds[1], STDOUT_FILENO);
    posix_spawn_file_actions_adddup2(&actions, fds[1], STDERR_FILENO);
    posix_spawn_file_actions_addclose(&actions, fds[0]);
    posix_spawn_file_actions_addclose(&actions, fds[1]);

    pid_t pid = 0;
    int spawnError = posix_spawn(&pid, binary, &actions, NULL, argv, environ);
    posix_spawn_file_actions_destroy(&actions);
    close(fds[1]);
    if (spawnError != 0) {
        close(fds[0]);
        if (outputOut) *outputOut = [NSString stringWithFormat:@"posix_spawn error %d (%s)", spawnError, strerror(spawnError)];
        return -1;
    }

    fcntl(fds[0], F_SETFL, O_NONBLOCK);
    NSMutableData *data = [NSMutableData data];
    char buffer[4096];
    int status = 0;
    BOOL exited = NO;
    BOOL timedOut = NO;
    NSTimeInterval deadline = [NSDate timeIntervalSinceReferenceDate] + timeoutSeconds;

    while (!exited) {
        for (;;) {
            ssize_t n = read(fds[0], buffer, sizeof(buffer));
            if (n > 0) {
                [data appendBytes:buffer length:(NSUInteger)n];
            } else {
                break;
            }
        }
        pid_t w = waitpid(pid, &status, WNOHANG);
        if (w == pid) {
            exited = YES;
        } else if (w < 0 && errno != EINTR) {
            exited = YES;
            status = 0;
        } else if ([NSDate timeIntervalSinceReferenceDate] > deadline) {
            timedOut = YES;
            kill(pid, SIGKILL);
            waitpid(pid, &status, 0);
            exited = YES;
        } else {
            usleep(50000);
        }
    }

    for (;;) {
        ssize_t n = read(fds[0], buffer, sizeof(buffer));
        if (n > 0) {
            [data appendBytes:buffer length:(NSUInteger)n];
        } else {
            break;
        }
    }
    close(fds[0]);

    NSString *out = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
    if (!out) out = [[NSString alloc] initWithData:data encoding:NSISOLatin1StringEncoding] ?: @"";
    if (outputOut) *outputOut = out;

    if (timedOut) return 124;
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    return -1;
}

static NSString *find_data_container_for_bundle(NSString *bundleID);

static NSString *dopamine_documents_directory(void)
{
    NSString *bundleID = [NSBundle mainBundle].bundleIdentifier;
    if (getuid() == 0 && bundleID.length) {
        NSString *container = find_data_container_for_bundle(bundleID);
        if (container.length) {
            return [container stringByAppendingPathComponent:@"Documents"];
        }
    }
    const char *home = getenv("HOME");
    if (home && strstr(home, "/Containers/Data/Application/")) {
        return [[NSString stringWithUTF8String:home] stringByAppendingPathComponent:@"Documents"];
    }
    NSString *documents = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    if (documents.length && ![documents isEqualToString:@"/var/root/Documents"] && ![documents hasPrefix:@"/var/root/"]) {
        return documents;
    }
    return @"/var/mobile/Documents";
}

static NSString *write_dopamine_log(NSString *fileName, NSString *title, NSString *body)
{
    NSString *documents = dopamine_documents_directory();
    NSString *docLogPath = [documents stringByAppendingPathComponent:fileName];
    NSString *systemLogPath = [@"/var/mobile/Library/Logs/Dopamine" stringByAppendingPathComponent:fileName];
    NSMutableArray<NSString *> *candidates = [NSMutableArray arrayWithObjects:docLogPath, systemLogPath, nil];
    const char *jbRoot = JBROOT_PATH("");
    if (jbRoot && jbRoot[0]) {
        [candidates addObject:[NSString stringWithFormat:@"%s/var/log/dopamine-%@", jbRoot, fileName]];
    }
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *header = [NSString stringWithFormat:@"=== Dopamine %@ %@ ===\n", title, [NSDate date]];
    NSString *full = [header stringByAppendingString:body ?: @""];
    for (NSString *path in candidates) {
        NSString *dir = [path stringByDeletingLastPathComponent];
        [fm createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
        NSError *writeError = nil;
        if ([full writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:&writeError]) {
            return path;
        }
        NSLog(@"[Dopamine] failed writing %@ log to %@: %@", title, path, writeError);
    }
    return nil;
}

static NSString *write_sileo_log(NSString *body)
{
    return write_dopamine_log(@"sileo-install.log", @"Sileo verification", body);
}

static NSString *find_data_container_for_bundle(NSString *bundleID)
{
    if (bundleID.length == 0) return nil;
    NSString *base = @"/private/var/mobile/Containers/Data/Application";
    NSArray<NSString *> *entries = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:base error:nil];
    for (NSString *entry in entries) {
        NSString *containerPath = [base stringByAppendingPathComponent:entry];
        NSString *metadataPath = [containerPath stringByAppendingPathComponent:@".com.apple.mobile_container_manager.metadata.plist"];
        NSDictionary *metadata = [NSDictionary dictionaryWithContentsOfFile:metadataPath];
        if ([metadata[@"MCMMetadataIdentifier"] isEqualToString:bundleID]) {
            return containerPath;
        }
    }
    return nil;
}

typedef NS_ENUM(NSInteger, SileoBinaryState) {
    SileoBinaryUnknown,
    SileoBinaryStock,
    SileoBinaryPatched,
};

static SileoBinaryState sileo_binary_state(const char *path)
{
    // Accept the exact package binary and the ad hoc CodeDirectory form iOS
    // creates when launching it. The patched executable has the same two forms.
    static const unsigned char stock[][CC_SHA256_DIGEST_LENGTH] = {
        // Binary in the bundled Debian package.
        {0x90, 0xfe, 0x89, 0x71, 0xb8, 0xe9, 0xb6, 0xf0,
         0xac, 0xef, 0xc2, 0x68, 0x24, 0xea, 0x50, 0xc5,
         0x69, 0x99, 0x5d, 0x67, 0x98, 0x1e, 0x6a, 0x1b,
         0xc0, 0x68, 0xc5, 0x15, 0x64, 0x15, 0x35, 0x52},
        // The same executable after the installed CodeDirectory was marked ad hoc.
        {0x5f, 0xab, 0x8f, 0xdc, 0x8a, 0x59, 0xfa, 0x6d,
         0x4d, 0x21, 0xf4, 0xe9, 0x4b, 0x4c, 0xad, 0x20,
         0xb6, 0x75, 0xa5, 0x21, 0xda, 0x49, 0x40, 0xef,
         0x65, 0x44, 0xd5, 0x65, 0xb5, 0x49, 0x34, 0x16},
    };
    static const unsigned char patched[][CC_SHA256_DIGEST_LENGTH] = {
        // Bundled, signed replacement.
        {0x0c, 0x0f, 0xe0, 0x4c, 0x9c, 0xdd, 0x07, 0xfc,
         0xc8, 0x9b, 0xec, 0xa5, 0x42, 0x01, 0x21, 0xf9,
         0x25, 0x73, 0x94, 0x1b, 0xb0, 0xe6, 0x70, 0xd7,
         0x51, 0x25, 0xa3, 0x40, 0x00, 0x8d, 0xff, 0x87},
        // The replacement after the installed CodeDirectory is marked ad hoc.
        {0xef, 0xcd, 0xac, 0x2f, 0xe2, 0x62, 0x46, 0x05,
         0xbc, 0xe1, 0xd2, 0xc0, 0xe7, 0x81, 0xf2, 0x30,
         0x95, 0x03, 0x3b, 0x4c, 0x63, 0xfe, 0x65, 0xc7,
         0x3e, 0x2f, 0xe7, 0x40, 0x7e, 0xf2, 0xd0, 0x75},
    };
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return SileoBinaryUnknown;
    struct stat st;
    BOOL valid = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
                 (st.st_size == 4539872 || st.st_size == 4517744);
    void *bytes = valid ? mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0) : MAP_FAILED;
    close(fd);
    if (bytes == MAP_FAILED) return SileoBinaryUnknown;
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(bytes, (CC_LONG)st.st_size, digest);
    munmap(bytes, (size_t)st.st_size);
    for (size_t i = 0; i < sizeof stock / sizeof stock[0]; i++) {
        if (memcmp(digest, stock[i], sizeof stock[i]) == 0) return SileoBinaryStock;
    }
    for (size_t i = 0; i < sizeof patched / sizeof patched[0]; i++) {
        if (memcmp(digest, patched[i], sizeof patched[i]) == 0) return SileoBinaryPatched;
    }
    return SileoBinaryUnknown;
}

struct hfs_mount_args {
    char    *fspec;
    uid_t    hfs_uid;        /* uid that owns hfs files (standard HFS only) */
    gid_t    hfs_gid;        /* gid that owns hfs files (standard HFS only) */
    mode_t    hfs_mask;        /* mask to be applied for hfs perms  (standard HFS only) */
    uint32_t hfs_encoding;        /* encoding for this volume (standard HFS only) */
    struct    timezone hfs_timezone;    /* user time zone info (standard HFS only) */
    int        flags;            /* mounting flags, see below */
    int     journal_tbuffer_size;   /* size in bytes of the journal transaction buffer */
    int        journal_flags;          /* flags to pass to journal_open/create */
    int        journal_disable;        /* don't use journaling (potentially dangerous) */
};

NSString *const bootstrapErrorDomain = @"BootstrapErrorDomain";

@implementation DOBootstrapper

- (instancetype)init
{
    self = [super init];
    if (self) {
        /*NSURLSessionConfiguration *config = [NSURLSessionConfiguration backgroundSessionConfigurationWithIdentifier:@"com.opa334.bootstrapper.background-session"];
        _urlSession = [NSURLSession sessionWithConfiguration:config delegate:self delegateQueue:nil];*/
    }
    return self;
}

- (NSError *)extractTar:(NSString *)tarPath toPath:(NSString *)destinationPath
{
    int r = libarchive_unarchive(tarPath.fileSystemRepresentation, destinationPath.fileSystemRepresentation);
    if (r != 0) {
        return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedExtracting userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"libarchive returned %d", r]}];
    }
    return nil;
}

- (BOOL)deleteSymlinkAtPath:(NSString *)path error:(NSError **)error
{
    NSDictionary<NSFileAttributeKey, id> *attributes = [[NSFileManager defaultManager] attributesOfItemAtPath:path error:error];
    if (!attributes) return YES;
    if (attributes[NSFileType] == NSFileTypeSymbolicLink) {
        return [[NSFileManager defaultManager] removeItemAtPath:path error:error];
    }
    return NO;
}

- (BOOL)fileOrSymlinkExistsAtPath:(NSString *)path
{
    if ([[NSFileManager defaultManager] fileExistsAtPath:path]) return YES;
    
    NSDictionary<NSFileAttributeKey, id> *attributes = [[NSFileManager defaultManager] attributesOfItemAtPath:path error:nil];
    if (attributes) {
        if (attributes[NSFileType] == NSFileTypeSymbolicLink) {
            return YES;
        }
    }
    
    return NO;
}

- (NSError *)createSymlinkAtPath:(NSString *)path toPath:(NSString *)destinationPath createIntermediateDirectories:(BOOL)createIntermediate
{
    NSError *error;
    NSString *parentPath = [path stringByDeletingLastPathComponent];
    if (![[NSFileManager defaultManager] fileExistsAtPath:parentPath]) {
        if (!createIntermediate) return [NSError errorWithDomain:bootstrapErrorDomain code:-1 userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Failed create %@->%@ symlink: Parent dir does not exists", path, destinationPath]}];
        if (![[NSFileManager defaultManager] createDirectoryAtPath:parentPath withIntermediateDirectories:YES attributes:nil error:&error]) return error;
    }
    
    [[NSFileManager defaultManager] createSymbolicLinkAtPath:path withDestinationPath:destinationPath error:&error];
    return error;
}

- (BOOL)isPrivatePrebootMountedWritable
{
    struct statfs ppStfs;
    statfs([[DOEnvironmentManager sharedManager] privatePrebootPath].fileSystemRepresentation, &ppStfs);
    return !(ppStfs.f_flags & MNT_RDONLY);
}

- (int)remountPrivatePrebootWritable:(BOOL)writable
{
    const char *ppPath = [[DOEnvironmentManager sharedManager] privatePrebootPath].fileSystemRepresentation;

    struct statfs ppStfs;
    int r = statfs(ppPath, &ppStfs);
    if (r != 0) return r;
    
    uint32_t flags = MNT_UPDATE;
    if (!writable) {
        flags |= MNT_RDONLY;
    }
    struct hfs_mount_args mntargs =
    {
        .fspec = ppStfs.f_mntfromname,
        .hfs_mask = 0,
    };
    return mount("apfs", ppPath, flags, &mntargs);
}

- (NSError *)ensurePrivatePrebootIsWritable
{
    if (![self isPrivatePrebootMountedWritable]) {
        int r = [self remountPrivatePrebootWritable:YES];
        if (r != 0) {
            return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedRemount userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Remounting /private/preboot as writable failed with error: %s", strerror(errno)]}];
        }
    }
    return nil;
}

- (void)fixupPathPermissions
{
    // Ensure the following paths are owned by root:wheel and have permissions of 755:
    // /private
    // /private/preboot
    // /private/preboot/UUID
    // /private/preboot/UUID/dopamine-<UUID>
    // /private/preboot/UUID/dopamine-<UUID>/procursus

    NSString *tmpPath = JBROOT_PATH(@"/");
    while (![tmpPath isEqualToString:@"/"]) {
        struct stat s;
        stat(tmpPath.fileSystemRepresentation, &s);
        if (s.st_uid != 0 || s.st_gid != 0) {
            chown(tmpPath.fileSystemRepresentation, 0, 0);
        }
        if ((s.st_mode & S_IRWXU) != 0755) {
            chmod(tmpPath.fileSystemRepresentation, 0755);
        }
        tmpPath = [tmpPath stringByDeletingLastPathComponent];
    }
}

- (void)patchBasebinDaemonPlist:(NSString *)plistPath
{
    NSMutableDictionary *plistDict = [NSMutableDictionary dictionaryWithContentsOfFile:plistPath];
    if (plistDict) {
        bool madeChanges = NO;
        NSMutableArray *programArguments = ((NSArray *)plistDict[@"ProgramArguments"]).mutableCopy;
        for (NSString *argument in [programArguments reverseObjectEnumerator]) {
            if ([argument containsString:@"@JBROOT@"]) {
                programArguments[[programArguments indexOfObject:argument]] = [argument stringByReplacingOccurrencesOfString:@"@JBROOT@" withString:JBROOT_PATH(@"/")];
                madeChanges = YES;
            }
        }
        if (madeChanges) {
            plistDict[@"ProgramArguments"] = programArguments.copy;
            [plistDict writeToFile:plistPath atomically:NO];
        }
    }
}

- (void)patchBasebinDaemonPlists
{
    NSURL *basebinDaemonsURL = [NSURL fileURLWithPath:JBROOT_PATH(@"/basebin/LaunchDaemons")];
    for (NSURL *basebinDaemonURL in [[NSFileManager defaultManager] contentsOfDirectoryAtURL:basebinDaemonsURL includingPropertiesForKeys:nil options:0 error:nil]) {
        [self patchBasebinDaemonPlist:basebinDaemonURL.path];
    }
}

- (NSString *)bootstrapVersion
{
    uint64_t cfver = (((uint64_t)kCFCoreFoundationVersionNumber / 100) * 100);
    if (cfver >= 2000) {
        return @"1900";
    }
    return [NSString stringWithFormat:@"%llu", cfver];
}

- (NSURL *)bootstrapURL
{
    return [NSURL URLWithString:[NSString stringWithFormat:@"https://apt.procurs.us/bootstraps/%@/bootstrap-ssh-iphoneos-arm64.tar.zst", [self bootstrapVersion]]];
}

/*- (void)downloadBootstrapWithCompletion:(void (^)(NSString *path, NSError *error))completion
{
    NSURL *bootstrapURL = [self bootstrapURL];
    if (!bootstrapURL) {
        completion(nil, [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedToGetURL userInfo:@{NSLocalizedDescriptionKey : @"Failed to obtain bootstrap URL"}]);
        return;
    }
    
    _downloadCompletionBlock = ^(NSURL * _Nullable location, NSError * _Nullable error) {
        NSError *ourError;
        if (error) {
            ourError = [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedToDownload userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Failed to download bootstrap: %@", error.localizedDescription]}];
        }
        completion(location.path, ourError);
    };
    
    _bootstrapDownloadTask = [_urlSession downloadTaskWithURL:bootstrapURL];
    [_bootstrapDownloadTask resume];
}*/

- (void)extractBootstrap:(NSString *)path withCompletion:(void (^)(NSError *))completion
{
    NSString *bootstrapTar = [@"/var/tmp" stringByAppendingPathComponent:@"bootstrap.tar"];
    NSError *decompressionError = [self decompressZstd:path toTar:bootstrapTar];
    if (decompressionError) {
        completion(decompressionError);
        return;
    }
    
    decompressionError = [self extractTar:bootstrapTar toPath:@"/"];
    if (decompressionError) {
        completion(decompressionError);
        return;
    }
    
    [[NSData data] writeToFile:JBROOT_PATH(@"/.installed_dopamine") atomically:YES];
    completion(nil);
}

- (NSError *)updateVarJbSymlink
{
    // Remove /var/jb as it might be wrong
    NSError *error;
    if (![self deleteSymlinkAtPath:@"/var/jb" error:&error]) {
        if ([[NSFileManager defaultManager] fileExistsAtPath:@"/var/jb"]) {
            if (![[NSFileManager defaultManager] removeItemAtPath:@"/var/jb" error:&error]) {
                return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedReplacing userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Removing /var/jb directory failed with error: %@", error]}];
            }
        }
        else {
            return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedReplacing userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Removing /var/jb symlink failed with error: %@", error]}];
        }
    }

    return [self createSymlinkAtPath:@"/var/jb" toPath:JBROOT_PATH(@"/") createIntermediateDirectories:YES];;
}

- (void)prepareBootstrapWithCompletion:(void (^)(NSError *))completion
{
    [[DOUIManager sharedInstance] sendLog:@"Updating BaseBin" debug:NO];

    // Ensure /private/preboot is mounted writable (Not writable by default on iOS <=15)
    NSError *error = [self ensurePrivatePrebootIsWritable];
    if (error) {
        completion(error);
        return;
    }
    
    [self fixupPathPermissions];
    
    // Clean up xinaA15 v1 leftovers if desired
    if (![[NSFileManager defaultManager] fileExistsAtPath:@"/var/.keep_symlinks"]) {
        NSArray *xinaLeftoverSymlinks = @[
            @"/var/alternatives",
            @"/var/ap",
            @"/var/apt",
            @"/var/bin",
            @"/var/bzip2",
            @"/var/cache",
            @"/var/dpkg",
            @"/var/etc",
            @"/var/gzip",
            @"/var/lib",
            @"/var/Lib",
            @"/var/libexec",
            @"/var/Library",
            @"/var/LIY",
            @"/var/Liy",
            @"/var/local",
            @"/var/newuser",
            @"/var/profile",
            @"/var/sbin",
            @"/var/suid_profile",
            @"/var/sh",
            @"/var/sy",
            @"/var/share",
            @"/var/ssh",
            @"/var/sudo_logsrvd.conf",
            @"/var/suid_profile",
            @"/var/sy",
            @"/var/usr",
            @"/var/zlogin",
            @"/var/zlogout",
            @"/var/zprofile",
            @"/var/zshenv",
            @"/var/zshrc",
            @"/var/log/dpkg",
            @"/var/log/apt",
        ];
        NSArray *xinaLeftoverFiles = @[
            @"/var/lib",
            @"/var/master.passwd"
        ];
        
        for (NSString *xinaLeftoverSymlink in xinaLeftoverSymlinks) {
            [self deleteSymlinkAtPath:xinaLeftoverSymlink error:nil];
        }
        
        for (NSString *xinaLeftoverFile in xinaLeftoverFiles) {
            if ([[NSFileManager defaultManager] fileExistsAtPath:xinaLeftoverFile]) {
                [[NSFileManager defaultManager] removeItemAtPath:xinaLeftoverFile error:nil];
            }
        }
    }
    
    NSString *basebinPath = JBROOT_PATH(@"/basebin");
    NSString *installedPath = JBROOT_PATH(@"/.installed_dopamine");
    error = [self updateVarJbSymlink];
    if (error) {
        completion(error);
        return;
    }
    
    if ([[NSFileManager defaultManager] fileExistsAtPath:basebinPath]) {
        if (![[NSFileManager defaultManager] removeItemAtPath:basebinPath error:&error]) {
            BOOL recovered = NO;

            NSString *corruptedFilePath = JBROOT_PATH(@"/basebin/gen/dyld.old");
            if ([[NSFileManager defaultManager] fileExistsAtPath:corruptedFilePath]) {
                if (![[NSFileManager defaultManager] removeItemAtPath:corruptedFilePath error:nil]) {
                    // Try to recover from file system corruption
                    // In Dopamine 3.0 - 3.0.6 there was an OOB kwritebuf in jbupdate that could cause a panic
                    // This would sometimes leave /var/jb/basebin/gen/dyld.old behind in a corrupted state
                    // We cannot delete this file unfortunately, but we can move it

                    NSString *activePrebootPath = [[DOEnvironmentManager sharedManager] activePrebootPath];

                    NSString *characterSet = @"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
                    NSUInteger stringLen = 6;
                    NSMutableString *randomString = [NSMutableString stringWithCapacity:stringLen];
                    for (NSUInteger i = 0; i < stringLen; i++) {
                        NSUInteger randomIndex = arc4random_uniform((uint32_t)[characterSet length]);
                        unichar randomCharacter = [characterSet characterAtIndex:randomIndex];
                        [randomString appendFormat:@"%C", randomCharacter];
                    }

                    NSString *orphanedName = [NSString stringWithFormat:@"orphaned-%@", randomString];
                    NSString *orphanedPath = [activePrebootPath stringByAppendingPathComponent:orphanedName];
                    [[NSFileManager defaultManager] moveItemAtPath:corruptedFilePath toPath:orphanedPath error:nil];

                    if ([[NSFileManager defaultManager] removeItemAtPath:basebinPath error:&error]) {
                        // If now that the file is moved, we can remove the basebin dir, consider the issue solved
                        recovered = YES;
                        error = nil;
                    }
                }
            }

            if (!recovered) {
                completion([NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedExtracting userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Failed deleting existing basebin file with error: %@", error.localizedDescription]}]);
                return;
            }
        }
    }
    error = [self extractTar:[[NSBundle mainBundle].bundlePath stringByAppendingPathComponent:@"basebin.tar"] toPath:JBROOT_PATH(@"/")];
    if (error) {
        completion(error);
        return;
    }
    [self patchBasebinDaemonPlists];
    
    void (^bootstrapFinishedCompletion)(NSError *) = ^(NSError *error){
        if (error) {
            completion(error);
            return;
        }
        
        NSString *sourcesPath = JBROOT_PATH(@"/etc/apt/sources.list.d/default.sources");
        if (![[NSFileManager defaultManager] fileExistsAtPath:sourcesPath]) {
            NSString *defaultSources = @"Types: deb\n"
                @"URIs: https://repo.chariz.com/\n"
                @"Suites: ./\n"
                @"Components:\n"
                @"\n"
                @"Types: deb\n"
                @"URIs: https://havoc.app/\n"
                @"Suites: ./\n"
                @"Components:\n"
                @"\n"
                @"Types: deb\n"
                @"URIs: https://ellekit.space/\n"
                @"Suites: ./\n"
                @"Components:\n";
            NSError *sourcesError = nil;
            if (![defaultSources writeToFile:sourcesPath atomically:YES
                                      encoding:NSUTF8StringEncoding error:&sourcesError]) {
                completion([NSError errorWithDomain:bootstrapErrorDomain
                                               code:BootstrapErrorCodeFailedFinalising
                                           userInfo:@{NSLocalizedDescriptionKey:
                                               [NSString stringWithFormat:@"Failed writing APT sources: %@", sourcesError.localizedDescription]}]);
                return;
            }
        }
        
        NSString *mobilePreferencesPath = JBROOT_PATH(@"/var/mobile/Library/Preferences");
        if (![[NSFileManager defaultManager] fileExistsAtPath:mobilePreferencesPath]) {
            NSDictionary<NSFileAttributeKey, id> *attributes = @{
                NSFilePosixPermissions : @0755,
                NSFileOwnerAccountID : @501,
                NSFileGroupOwnerAccountID : @501,
            };
            [[NSFileManager defaultManager] createDirectoryAtPath:mobilePreferencesPath withIntermediateDirectories:YES attributes:attributes error:nil];
        }
        
        JBFixMobilePermissions();

        completion(nil);
    };
    
    
    BOOL needsBootstrap = ![[NSFileManager defaultManager] fileExistsAtPath:installedPath];
    if (needsBootstrap) {
        // First, wipe any existing content that's not basebin
        for (NSURL *subItemURL in [[NSFileManager defaultManager] contentsOfDirectoryAtURL:[NSURL fileURLWithPath:JBROOT_PATH(@"/")] includingPropertiesForKeys:nil options:0 error:nil]) {
            if (![subItemURL.lastPathComponent isEqualToString:@"basebin"]) {
                [[NSFileManager defaultManager] removeItemAtURL:subItemURL error:nil];
            }
        }
        
        /*void (^bootstrapDownloadCompletion)(NSString *, NSError *) = ^(NSString *path, NSError *error) {
            if (error) {
                completion(error);
                return;
            }
            [self extractBootstrap:path withCompletion:bootstrapFinishedCompletion];
        };*/
        
        [[DOUIManager sharedInstance] sendLog:@"Extracting Bootstrap" debug:NO];

        NSString *bootstrapZstdPath = [NSString stringWithFormat:@"%@/bootstrap_%@.tar.zst", [NSBundle mainBundle].bundlePath, [self bootstrapVersion]];
        [self extractBootstrap:bootstrapZstdPath withCompletion:bootstrapFinishedCompletion];

        /*NSString *documentsCandidate = @"/var/mobile/Documents/bootstrap.tar.zstd";
        NSString *bundleCandidate = [[NSBundle mainBundle].bundlePath stringByAppendingPathComponent:@"bootstrap.tar.zstd"];
        // Check if the user provided a bootstrap
        if ([[NSFileManager defaultManager] fileExistsAtPath:documentsCandidate]) {
            bootstrapDownloadCompletion(documentsCandidate, nil);
        }
        else if ([[NSFileManager defaultManager] fileExistsAtPath:bundleCandidate]) {
            bootstrapDownloadCompletion(bundleCandidate, nil);
        }
        else {
            [[DOUIManager sharedInstance] sendLog:@"Downloading Bootstrap" debug:NO];
            [self downloadBootstrapWithCompletion:bootstrapDownloadCompletion];
        }*/
    }
    else {
        bootstrapFinishedCompletion(nil);
    }
}

- (int)installPackage:(NSString *)packagePath
{
    if (getuid() == 0) {
        return exec_cmd_trusted(JBROOT_PATH("/usr/bin/dpkg"), "-i", packagePath.fileSystemRepresentation, NULL);
    }
    else {
        // idk why but waitpid sometimes fails and this returns -1, so we just ignore the return value
        exec_cmd(JBROOT_PATH("/basebin/jbctl"), "internal", "install_pkg", packagePath.fileSystemRepresentation, NULL);
        return 0;
    }
}

- (int)uninstallPackageWithIdentifier:(NSString *)identifier
{
    return exec_cmd_trusted(JBROOT_PATH("/usr/bin/dpkg"), "-r", identifier.UTF8String, NULL);
}

- (NSString *)installedVersionForPackageWithIdentifier:(NSString *)identifier
{
    NSString *dpkgStatus = [NSString stringWithContentsOfFile:JBROOT_PATH(@"/var/lib/dpkg/status") encoding:NSUTF8StringEncoding error:nil];
    NSString *packageStartLine = [NSString stringWithFormat:@"Package: %@", identifier];
    
    NSArray *packageInfos = [dpkgStatus componentsSeparatedByString:@"\n\n"];
    for (NSString *packageInfo in packageInfos) {
        if ([packageInfo hasPrefix:packageStartLine]) {
            __block NSString *version = nil;
            [packageInfo enumerateLinesUsingBlock:^(NSString * _Nonnull line, BOOL * _Nonnull stop) {
                if ([line hasPrefix:@"Version: "]) {
                    version = [line substringFromIndex:9];
                }
            }];
            return version;
        }
    }
    return nil;
}

- (NSError *)installPackageManagers
{
    NSArray *enabledPackageManagers = [[DOUIManager sharedInstance] enabledPackageManagers];
    for (NSDictionary *packageManagerDict in enabledPackageManagers) {
        NSString *path = [[NSBundle mainBundle].bundlePath stringByAppendingPathComponent:packageManagerDict[@"Package"]];
        NSString *name = packageManagerDict[@"Display Name"];
        int r = [self installPackage:path];
        if (r != 0) {
            NSString *message = [NSString stringWithFormat:@"Failed to install %@: %d\n", name, r];
            NSString *logPath = write_sileo_log([message stringByAppendingString:@"\nRESULT: FAILURE\n"]);
            if (logPath) message = [message stringByAppendingFormat:@"\nLog: %@", logPath];
            return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedFinalising userInfo:@{NSLocalizedDescriptionKey : message}];
        }
    }
    return nil;
}

- (NSError *)reinstallPackageManagers
{
    // Reinstall, patch, re-register with lsd, then verify the complete Sileo
    // installation. Any failure is returned to the UI and written to a log.
    NSError *error = [self installPackageManagers];
    if (error) return error;

    error = [self repairSileoRootHelper];
    if (error) {
        NSString *logPath = write_sileo_log([NSString stringWithFormat:@"repairSileoRootHelper failed: %@\nRESULT: FAILURE\n", error]);
        return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedFinalising userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"%@\nLog: %@", error.localizedDescription, logPath ?: @"unavailable"]}];
    }

    error = [self repairSileoExecutable];
    if (error) {
        NSString *logPath = write_sileo_log([NSString stringWithFormat:@"repairSileoExecutable failed: %@\nRESULT: FAILURE\n", error]);
        return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedFinalising userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"%@\nLog: %@", error.localizedDescription, logPath ?: @"unavailable"]}];
    }

    return [self registerAndVerifySileoInstallation];
}

- (NSError *)registerAndVerifySileoInstallation
{
    NSMutableString *log = [NSMutableString string];
    NSFileManager *fileManager = [NSFileManager defaultManager];
    NSString *uicachePath = JBROOT_PATH(@"/usr/bin/uicache");
    jbclient_trust_file_by_path(uicachePath.UTF8String);

    // Register every jailbreak app explicitly. On iOS 27 `uicache -a` does not
    // add rootless apps to lsd's database; `uicache -p <path>` does. During a
    // fresh jailbreak lsd is still the stock process until it is respawned
    // (the userspace reboot happens later), so restart lsd and retry if the
    // first registration is not visible in `uicache -l`.
    NSString *appsPath = JBROOT_PATH(@"/Applications");
    NSArray<NSString *> *apps = [fileManager contentsOfDirectoryAtPath:appsPath error:nil];
    BOOL sileoRegisteredCommandOK = NO;
    NSString *uicacheListOut = nil;
    int listRc = -1;
    BOOL listContainsSileo = NO;
    if (!apps) {
        [log appendFormat:@"Failed to enumerate %@\n", appsPath];
    }
    for (int attempt = 0; attempt < 3; attempt++) {
        sileoRegisteredCommandOK = NO;
        for (NSString *appName in apps) {
            if (![appName hasSuffix:@".app"]) continue;
            NSString *appPath = [appsPath stringByAppendingPathComponent:appName];
            char *argv[] = {(char *)uicachePath.UTF8String, "-p", (char *)appPath.fileSystemRepresentation, NULL};
            NSString *cmdOut = nil;
            int rc = run_command_capture(argv[0], argv, 15, &cmdOut);
            [log appendFormat:@"[attempt %d] uicache -p %@ -> rc=%d\n%s\n", attempt + 1, appPath, rc, cmdOut.UTF8String ?: ""];
            if ([appName isEqualToString:@"Sileo.app"] && rc == 0) sileoRegisteredCommandOK = YES;
        }
        uicacheListOut = nil;
        char *listArgv[] = {(char *)uicachePath.UTF8String, "-l", NULL};
        listRc = run_command_capture(listArgv[0], listArgv, 15, &uicacheListOut);
        listContainsSileo = uicacheListOut &&
            [uicacheListOut rangeOfString:@"org.coolstar.SileoStore"].location != NSNotFound &&
            [uicacheListOut rangeOfString:@"Sileo.app"].location != NSNotFound;
        [log appendFormat:@"[attempt %d] uicache -l -> rc=%d, contains Sileo: %s\n", attempt + 1, listRc, listContainsSileo ? "yes" : "NO"];
        if (sileoRegisteredCommandOK && listRc == 0 && listContainsSileo) break;
        if (attempt < 2) {
            NSString *killallPath = JBROOT_PATH(@"/usr/bin/killall");
            if (killallPath.length) {
                jbclient_trust_file_by_path(killallPath.UTF8String);
                char *killArgv[] = {(char *)killallPath.UTF8String, "-9", "lsd", NULL};
                NSString *killOut = nil;
                int killRc = run_command_capture(killArgv[0], killArgv, 5, &killOut);
                [log appendFormat:@"[retry %d] restarting lsd -> rc=%d %s\n", attempt + 1, killRc, killOut.UTF8String ?: ""];
            }
            usleep(1500000);
        }
    }

    NSString *sileoVersion = [self installedVersionForPackageWithIdentifier:@"org.coolstar.sileo"];
    [log appendFormat:@"dpkg org.coolstar.sileo version: %@\n", sileoVersion ?: @"MISSING"];

    NSString *sileoAppPath = JBROOT_PATH(@"/Applications/Sileo.app");
    NSString *sileoExecutablePath = [sileoAppPath stringByAppendingPathComponent:@"Sileo"];
    NSString *sileoHelperPath = [sileoAppPath stringByAppendingPathComponent:@"giveMeRoot"];
    BOOL appDirExists = [fileManager fileExistsAtPath:sileoAppPath];
    struct stat execStat;
    BOOL execExists = (stat(sileoExecutablePath.fileSystemRepresentation, &execStat) == 0);
    BOOL execIsRegular = execExists && S_ISREG(execStat.st_mode);
    BOOL execIsExecutable = execExists && (execStat.st_mode & (S_IXUSR | S_IXGRP | S_IXOTH | S_ISUID)) != 0;
    BOOL execNonEmpty = execExists && execStat.st_size > 0;
    SileoBinaryState binaryState = execExists ? sileo_binary_state(sileoExecutablePath.fileSystemRepresentation) : SileoBinaryUnknown;
    const char *binaryStateName = binaryState == SileoBinaryStock ? "stock" : (binaryState == SileoBinaryPatched ? "patched" : "unknown");
    struct stat helperStat;
    BOOL helperExists = (stat(sileoHelperPath.fileSystemRepresentation, &helperStat) == 0);
    BOOL helperIsRegular = helperExists && S_ISREG(helperStat.st_mode);
    BOOL helperIsSetuidRoot = helperExists && (helperStat.st_mode & S_ISUID) && helperStat.st_uid == 0 && helperStat.st_gid == 0;
    BOOL helperIsExecutable = helperExists && (helperStat.st_mode & (S_IXUSR | S_IXGRP | S_IXOTH)) != 0;

    [log appendFormat:@"Sileo.app exists: %s\n", appDirExists ? "yes" : "NO"];
    [log appendFormat:@"Sileo executable: exists=%s regular=%s executable=%s size=%lld state=%s\n",
        execExists ? "yes" : "NO", execIsRegular ? "yes" : "NO", execIsExecutable ? "yes" : "NO",
        execExists ? (long long)execStat.st_size : 0LL, binaryStateName];
    [log appendFormat:@"giveMeRoot helper: exists=%s regular=%s executable=%s setuidRoot=%s mode=%#o uid=%u gid=%u\n",
        helperExists ? "yes" : "NO", helperIsRegular ? "yes" : "NO", helperIsExecutable ? "yes" : "NO",
        helperIsSetuidRoot ? "yes" : "NO", helperExists ? (unsigned int)(helperStat.st_mode & 07777) : 0U,
        helperExists ? (unsigned int)helperStat.st_uid : 0U, helperExists ? (unsigned int)helperStat.st_gid : 0U];

    if (!listContainsSileo && uicacheListOut.length) {
        NSUInteger tailLen = MIN((NSUInteger)4000, uicacheListOut.length);
        [log appendFormat:@"uicache -l output (tail):\n%@\n", [uicacheListOut substringFromIndex:uicacheListOut.length - tailLen]];
    }

    NSMutableArray<NSString *> *failures = [NSMutableArray array];
    if (sileoVersion.length == 0) [failures addObject:@"Sileo is not installed according to dpkg (org.coolstar.sileo missing)"];
    if (!appDirExists) [failures addObject:@"Sileo.app is missing"];
    if (!execIsRegular || !execIsExecutable || !execNonEmpty) [failures addObject:@"Sileo executable is missing, empty, or not executable"];
    if ([sileoVersion isEqualToString:@"2.5.1"] && binaryState != SileoBinaryPatched)
        [failures addObject:[NSString stringWithFormat:@"Sileo executable is not the patched build (state=%s)", binaryStateName]];
    if (!helperIsRegular || !helperIsExecutable) [failures addObject:@"Sileo giveMeRoot helper is missing or not executable"];
    if (!helperIsSetuidRoot) [failures addObject:@"Sileo giveMeRoot helper is not setuid root"];
    if (!sileoRegisteredCommandOK) [failures addObject:@"uicache -p Sileo.app failed or timed out"];
    if (listRc != 0) [failures addObject:[NSString stringWithFormat:@"uicache -l failed (rc=%d)", listRc]];
    if (!listContainsSileo) [failures addObject:@"Sileo is not registered in the LaunchServices/icon database"];

    NSError *resultError = nil;
    if (failures.count) {
        [log appendFormat:@"RESULT: FAILURE\n%@\n", [failures componentsJoinedByString:@"\n"]];
        resultError = [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedFinalising
                                     userInfo:@{NSLocalizedDescriptionKey:
                                         [NSString stringWithFormat:@"Sileo installation incomplete:\n%@", [failures componentsJoinedByString:@"\n"]]}];
    } else {
        [log appendString:@"RESULT: SUCCESS\n"];
    }

    NSString *logPath = write_sileo_log(log);
    [log appendFormat:@"Log written to: %@\n", logPath ?: @"(failed)"];
    if (resultError) {
        NSLog(@"[Dopamine] Sileo verification FAILED: %@ (log: %@)", resultError.localizedDescription, logPath);
        [[DOUIManager sharedInstance] sendLog:[NSString stringWithFormat:@"Sileo verification failed (log: %@)", logPath ?: @"unavailable"] debug:NO];
        if (logPath) {
            NSString *msg = [NSString stringWithFormat:@"%@\n\nLog: %@", resultError.localizedDescription, logPath];
            resultError = [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedFinalising userInfo:@{NSLocalizedDescriptionKey: msg}];
        }
        return resultError;
    }
    NSLog(@"[Dopamine] Sileo verification succeeded (log: %@)", logPath);
    [[DOUIManager sharedInstance] sendLog:[NSString stringWithFormat:@"Sileo installed and registered (log: %@)", logPath ?: @"unavailable"] debug:YES];
    return nil;
}

- (BOOL)shouldInstallPackage:(NSString *)identifier
{
    NSString *bundledVersion = bundled_packages()[identifier];
    if (!bundledVersion) return NO;
    
    NSString *installedVersion = [self installedVersionForPackageWithIdentifier:identifier];
    if (!installedVersion) return YES;
    
    return [installedVersion numericalVersionRepresentation] < [bundledVersion numericalVersionRepresentation];
}

- (NSError *)repairSileoRootHelper
{
    // The replacement is built for this exact helper layout. Leave later
    // Sileo versions to their own package scripts.
    if (![[self installedVersionForPackageWithIdentifier:@"org.coolstar.sileo"] isEqualToString:@"2.5.1"]) return nil;
    NSString *helperPath = JBROOT_PATH(@"/Applications/Sileo.app/giveMeRoot");
    NSFileManager *fileManager = [NSFileManager defaultManager];
    if (![fileManager fileExistsAtPath:helperPath]) return nil;

    // Sileo 2.5.1 checks /Applications/Sileo.app/Sileo in giveMeRoot. On a
    // rootless install that path is on the sealed system volume, so its
    // parent-process check cannot begin. The bundled helper changes only
    // that path; its parent validation and entitlements are preserved.
    NSString *fixedPath = [[NSBundle mainBundle].bundlePath stringByAppendingPathComponent:@"giveMeRoot-sileo-fixed.bin"];
    NSError *error = nil;
    if (![fileManager contentsEqualAtPath:helperPath andPath:fixedPath]) {
        NSString *stagingPath = [helperPath stringByAppendingFormat:@".dopamine-%d", getpid()];
        [fileManager removeItemAtPath:stagingPath error:nil];
        if (![fileManager copyItemAtPath:fixedPath toPath:stagingPath error:&error]) {
            [fileManager removeItemAtPath:stagingPath error:nil];
            return error;
        }
        if (set_sileo_file_permissions(stagingPath.fileSystemRepresentation, 04755) != 0) {
            int savedErrno = errno;
            [fileManager removeItemAtPath:stagingPath error:nil];
            return [NSError errorWithDomain:NSPOSIXErrorDomain code:savedErrno
                                   userInfo:@{NSLocalizedDescriptionKey: @"Failed preparing Sileo root helper permissions"}];
        }
        if (rename(stagingPath.fileSystemRepresentation, helperPath.fileSystemRepresentation) != 0) {
            int savedErrno = errno;
            [fileManager removeItemAtPath:stagingPath error:nil];
            return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedFinalising
                                   userInfo:@{NSLocalizedDescriptionKey:
                                       [NSString stringWithFormat:@"Failed replacing Sileo root helper: %s", strerror(savedErrno)]}];
        }
    }
    if (set_sileo_file_permissions(helperPath.fileSystemRepresentation, 04755) != 0) {
        return [NSError errorWithDomain:NSPOSIXErrorDomain code:errno
                               userInfo:@{NSLocalizedDescriptionKey: @"Failed setting Sileo root helper permissions"}];
    }

    cdhash_t *cdhashes = NULL;
    uint32_t count = 0;
    file_collect_untrusted_cdhashes_by_path(helperPath.fileSystemRepresentation, &cdhashes, &count);
    if (count > 1 || (count == 1 && !cdhashes)) {
        free(cdhashes);
        return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedFinalising
                               userInfo:@{NSLocalizedDescriptionKey: @"Invalid Sileo root helper signature"}];
    }
    int trustResult = count == 1 ? jb_trustcache_add_cdhashes(cdhashes, 1) : 0;
    free(cdhashes);
    if (trustResult != 0) {
        return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedFinalising
                               userInfo:@{NSLocalizedDescriptionKey:
                                   [NSString stringWithFormat:@"Failed trusting Sileo root helper: %d", trustResult]}];
    }
    return nil;
}

- (NSError *)repairSileoExecutable
{
    if (![[self installedVersionForPackageWithIdentifier:@"org.coolstar.sileo"] isEqualToString:@"2.5.1"]) return nil;
    NSString *sileoPath = JBROOT_PATH(@"/Applications/Sileo.app/Sileo");
    NSFileManager *fileManager = [NSFileManager defaultManager];
    if (![fileManager fileExistsAtPath:sileoPath]) return nil;

    // Sileo 2.5.1 uses a root persona on iOS 13+, but this build's persona
    // spawn fails with EPERM on iOS 27. These two instruction changes select
    // Sileo's existing giveMeRoot path for APT and other root commands.
    NSString *fixedPath = [[NSBundle mainBundle].bundlePath stringByAppendingPathComponent:@"sileo-persona-fixed.bin"];
    NSError *error = nil;
    SileoBinaryState state = sileo_binary_state(sileoPath.fileSystemRepresentation);
    if (state == SileoBinaryUnknown) {
        [[DOUIManager sharedInstance] sendLog:@"Skipping unsupported Sileo executable" debug:YES];
        return nil;
    }
    if (state == SileoBinaryStock) {
        if (sileo_binary_state(fixedPath.fileSystemRepresentation) != SileoBinaryPatched) {
            return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedFinalising
                                   userInfo:@{NSLocalizedDescriptionKey: @"Invalid bundled Sileo executable"}];
        }
        NSString *stagingPath = [sileoPath stringByAppendingFormat:@".dopamine-%d", getpid()];
        [fileManager removeItemAtPath:stagingPath error:nil];
        if (![fileManager copyItemAtPath:fixedPath toPath:stagingPath error:&error]) {
            [fileManager removeItemAtPath:stagingPath error:nil];
            return error;
        }
        if (set_sileo_file_permissions(stagingPath.fileSystemRepresentation, 0755) != 0) {
            int savedErrno = errno;
            [fileManager removeItemAtPath:stagingPath error:nil];
            return [NSError errorWithDomain:NSPOSIXErrorDomain code:savedErrno
                                   userInfo:@{NSLocalizedDescriptionKey: @"Failed preparing Sileo executable permissions"}];
        }
        if (rename(stagingPath.fileSystemRepresentation, sileoPath.fileSystemRepresentation) != 0) {
            int savedErrno = errno;
            [fileManager removeItemAtPath:stagingPath error:nil];
            return [NSError errorWithDomain:NSPOSIXErrorDomain code:savedErrno
                                   userInfo:@{NSLocalizedDescriptionKey: @"Failed replacing Sileo executable"}];
        }
    }
    if (set_sileo_file_permissions(sileoPath.fileSystemRepresentation, 0755) != 0) {
        return [NSError errorWithDomain:NSPOSIXErrorDomain code:errno
                               userInfo:@{NSLocalizedDescriptionKey: @"Failed setting Sileo executable permissions"}];
    }

    cdhash_t *cdhashes = NULL;
    uint32_t count = 0;
    file_collect_untrusted_cdhashes_by_path(sileoPath.fileSystemRepresentation, &cdhashes, &count);
    if (count > 1 || (count == 1 && !cdhashes)) {
        free(cdhashes);
        return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedFinalising
                               userInfo:@{NSLocalizedDescriptionKey: @"Invalid Sileo executable signature"}];
    }
    int trustResult = count == 1 ? jb_trustcache_add_cdhashes(cdhashes, 1) : 0;
    free(cdhashes);
    if (trustResult != 0) {
        return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedFinalising
                               userInfo:@{NSLocalizedDescriptionKey: @"Failed trusting Sileo executable"}];
    }
    return nil;
}

- (NSError *)finalizeBootstrap
{
    // Initial setup on first jailbreak
    if ([[NSFileManager defaultManager] fileExistsAtPath:JBROOT_PATH(@"/prep_bootstrap.sh")]) {
        [[DOUIManager sharedInstance] sendLog:@"Finalizing Bootstrap" debug:NO];
        int r = exec_cmd_trusted(JBROOT_PATH("/bin/sh"), JBROOT_PATH("/prep_bootstrap.sh"), NULL);
        if (r != 0) {
            return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedFinalising userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"prep_bootstrap.sh returned %d\n", r]}];
        }
        
        NSError *error = [self installPackageManagers];
        if (error) return error;
    }

    NSError *helperError = [self repairSileoRootHelper];
    if (helperError) return helperError;
    NSError *sileoError = [self repairSileoExecutable];
    if (sileoError) return sileoError;

    // The ElleKit source needs this key before Sileo can refresh it. Bundle
    // the keyring so a fresh bootstrap does not depend on network access.
    if (![self installedVersionForPackageWithIdentifier:@"dhinakg-keyring"]) {
        NSString *keyringPath = [[NSBundle mainBundle].bundlePath stringByAppendingPathComponent:@"dhinakg-keyring.deb"];
        int r = [self installPackage:keyringPath];
        if (r != 0) {
            return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedFinalising
                                   userInfo:@{NSLocalizedDescriptionKey:
                                       [NSString stringWithFormat:@"Failed to install ElleKit keyring: %d", r]}];
        }
    }

    // Sileo copies package indexes here while running as mobile. An absent or
    // root-owned cache makes GET fail even when APT's own lists are valid.
    NSFileManager *fileManager = [NSFileManager defaultManager];
    NSString *sileoListsPath = JBROOT_PATH(@"/var/lib/apt/sileolists");
    NSDictionary *mobileOwner = @{NSFileOwnerAccountID: @501, NSFileGroupOwnerAccountID: @501};
    NSError *cacheError = nil;
    if (![fileManager createDirectoryAtPath:sileoListsPath withIntermediateDirectories:YES
                                attributes:@{NSFileOwnerAccountID: @501,
                                             NSFileGroupOwnerAccountID: @501,
                                             NSFilePosixPermissions: @0755}
                                     error:&cacheError] ||
        ![fileManager setAttributes:@{NSFileOwnerAccountID: @501,
                                     NSFileGroupOwnerAccountID: @501,
                                     NSFilePosixPermissions: @0755}
                      ofItemAtPath:sileoListsPath error:&cacheError]) {
        return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedFinalising
                               userInfo:@{NSLocalizedDescriptionKey:
                                   [NSString stringWithFormat:@"Failed preparing Sileo package lists: %@", cacheError.localizedDescription]}];
    }
    NSArray<NSString *> *cachedNames = [fileManager contentsOfDirectoryAtPath:sileoListsPath error:&cacheError];
    if (!cachedNames) return cacheError;
    for (NSString *name in cachedNames) {
        NSString *cachedPath = [sileoListsPath stringByAppendingPathComponent:name];
        NSDictionary *attributes = [fileManager attributesOfItemAtPath:cachedPath error:&cacheError];
        if (!attributes) return cacheError;
        if ([attributes[NSFileType] isEqualToString:NSFileTypeRegular] &&
            ![fileManager setAttributes:mobileOwner ofItemAtPath:cachedPath error:&cacheError]) {
            return cacheError;
        }
    }
    
    BOOL shouldInstallLibroot = [self shouldInstallPackage:@"libroot-dopamine"];
    BOOL shouldInstallLibkrw = [self shouldInstallPackage:@"libkrw0-dopamine"];
    BOOL shouldInstallBasebinLink = [self shouldInstallPackage:@"dopamine-basebin-link"];
    BOOL shouldInstallLaunchctl = NO;
    if (__builtin_available(iOS 19.0, *)) {
        shouldInstallLaunchctl = [self shouldInstallPackage:@"launchctl"];
    }
    
    if (shouldInstallLibroot || shouldInstallLibkrw || shouldInstallBasebinLink || shouldInstallLaunchctl) {
        [[DOUIManager sharedInstance] sendLog:@"Updating Bundled Packages" debug:NO];

        if (shouldInstallLaunchctl) {
            NSString *launchctlPath = [[NSBundle mainBundle].bundlePath stringByAppendingPathComponent:@"launchctl_1_1.2.0_iphoneos-arm64.deb"];
            int r = [self installPackage:launchctlPath];
            if (r != 0) return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedFinalising userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Failed to install launchctl: %d\n", r]}];
        }

        if (shouldInstallLibroot) {
            NSString *librootPath = [[NSBundle mainBundle].bundlePath stringByAppendingPathComponent:@"libroot.deb"];
            int r = [self installPackage:librootPath];
            if (r != 0) return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedFinalising userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Failed to install libroot: %d\n", r]}];
        }
        
        if (shouldInstallLibkrw) {
            NSString *libkrwPath = [[NSBundle mainBundle].bundlePath stringByAppendingPathComponent:@"libkrw-dopamine.deb"];
            int r = [self installPackage:libkrwPath];
            if (r != 0) return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedFinalising userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Failed to install the libkrw plugin: %d\n", r]}];
        }
        
        if (shouldInstallBasebinLink) {
            // Clean symlinks from earlier Dopamine versions
            if ([self fileOrSymlinkExistsAtPath:JBROOT_PATH(@"/usr/bin/opainject")]) {
                [[NSFileManager defaultManager] removeItemAtPath:JBROOT_PATH(@"/usr/bin/opainject") error:nil];
            }
            if ([self fileOrSymlinkExistsAtPath:JBROOT_PATH(@"/usr/bin/jbctl")]) {
                [[NSFileManager defaultManager] removeItemAtPath:JBROOT_PATH(@"/usr/bin/jbctl") error:nil];
            }
            if ([self fileOrSymlinkExistsAtPath:JBROOT_PATH(@"/usr/lib/libjailbreak.dylib")]) {
                [[NSFileManager defaultManager] removeItemAtPath:JBROOT_PATH(@"/usr/lib/libjailbreak.dylib") error:nil];
            }
            if ([self fileOrSymlinkExistsAtPath:JBROOT_PATH(@"/usr/bin/libjailbreak.dylib")]) {
                // Yes this exists >.< was a typo
                [[NSFileManager defaultManager] removeItemAtPath:JBROOT_PATH(@"/usr/bin/libjailbreak.dylib") error:nil];
            }
            
            NSString *basebinLinkPath = [[NSBundle mainBundle].bundlePath stringByAppendingPathComponent:@"basebin-link.deb"];
            int r = [self installPackage:basebinLinkPath];
            if (r != 0) return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedFinalising userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Failed to install basebin link: %d\n", r]}];
        }
    }

    // Register jailbreak apps with lsd and verify Sileo is completely
    // installed. On iOS 27 `uicache -a` does not add rootless apps; use
    // `uicache -p <bundle>` and confirm the result in `uicache -l`.
    NSError *verifyError = [self registerAndVerifySileoInstallation];
    if (verifyError) return verifyError;

    return nil;
}

- (NSDictionary *)jailbreakAppInfoForAppAtPath:(NSString *)appPath
{
    NSString *infoPath = [appPath stringByAppendingPathComponent:@"Info.plist"];
    NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:infoPath];
    NSString *bundleID = info[@"CFBundleIdentifier"];
    return @{
        @"path" : appPath ?: @"",
        @"bundleID" : [bundleID isKindOfClass:[NSString class]] ? bundleID : @"",
    };
}

- (NSError *)prepareJailbreakRemoval
{
    NSMutableString *log = [NSMutableString string];
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *uicachePath = JBROOT_PATH(@"/usr/bin/uicache");
    NSString *appsPath = JBROOT_PATH(@"/Applications");
    if (!uicachePath.length || !appsPath.length) {
        return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedFinalising
                               userInfo:@{NSLocalizedDescriptionKey: @"Could not locate jailbreak root path"}];
    }
    NSError *enumError = nil;
    NSArray<NSString *> *apps = [fm contentsOfDirectoryAtPath:appsPath error:&enumError];
    if (!apps) {
        [log appendFormat:@"Failed to enumerate jailbreak applications at %@: %@\n", appsPath, enumError.localizedDescription];
        NSString *logPath = write_dopamine_log(@"jailbreak-removal.log", @"Jailbreak removal", log);
        NSError *err = [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedFinalising
                                      userInfo:@{NSLocalizedDescriptionKey:
                                          [NSString stringWithFormat:@"Could not enumerate jailbreak apps: %@\nLog: %@", enumError.localizedDescription ?: @"unknown error", logPath ?: @"unavailable"]}];
        return err;
    }
    if (![fm fileExistsAtPath:uicachePath]) {
        [log appendFormat:@"Missing uicache at %@\n", uicachePath];
        NSString *logPath = write_dopamine_log(@"jailbreak-removal.log", @"Jailbreak removal", log);
        return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedFinalising
                               userInfo:@{NSLocalizedDescriptionKey:
                                   [NSString stringWithFormat:@"Missing uicache, cannot unregister jailbreak apps.\nLog: %@", logPath ?: @"unavailable"]}];
    }
    jbclient_trust_file_by_path(uicachePath.UTF8String);

    NSString *canonicalRoot = [[[NSString stringWithUTF8String:JBROOT_PATH("")] stringByResolvingSymlinksInPath] stringByStandardizingPath];
    while (canonicalRoot.length > 1 && [canonicalRoot hasSuffix:@"/"]) {
        canonicalRoot = [canonicalRoot substringToIndex:canonicalRoot.length - 1];
    }
    [log appendFormat:@"Jailbreak root: %@\n", canonicalRoot];

    NSMutableArray<NSDictionary *> *appInfos = [NSMutableArray array];
    NSMutableArray<NSString *> *containersToRemove = [NSMutableArray array];
    NSMutableArray<NSString *> *bundleIDs = [NSMutableArray array];

    for (NSString *appName in [apps sortedArrayUsingSelector:@selector(compare:)]) {
        if (![appName hasSuffix:@".app"]) continue;
        NSString *appPath = [appsPath stringByAppendingPathComponent:appName];
        NSDictionary *info = [self jailbreakAppInfoForAppAtPath:appPath];
        [appInfos addObject:info];
        NSString *bundleID = info[@"bundleID"];
        if (!bundleID.length) {
            [log appendFormat:@"Warning: no CFBundleIdentifier for %@\n", appPath];
            continue;
        }
        [bundleIDs addObject:bundleID];
        LSApplicationProxy *proxy = [LSApplicationProxy applicationProxyForIdentifier:bundleID];
        NSString *proxyBundlePath = [[proxy.bundleURL.path stringByResolvingSymlinksInPath] stringByStandardizingPath];
        if (proxy && proxy.installed && proxyBundlePath.length && [proxyBundlePath hasPrefix:canonicalRoot]) {
            NSArray *containerCandidates = nil;
            @try {
                id dataURL = [proxy valueForKey:@"dataContainerURL"];
                if ([dataURL isKindOfClass:[NSURL class]]) containerCandidates = @[dataURL];
                id groupURLs = [proxy valueForKey:@"groupContainerURLs"];
                if ([groupURLs isKindOfClass:[NSDictionary class]]) {
                    containerCandidates = [(containerCandidates ?: @[]) arrayByAddingObjectsFromArray:[groupURLs allValues]];
                }
            } @catch (NSException *exception) {
                [log appendFormat:@"Container lookup for %@ threw %@\n", bundleID, exception.reason];
            }
            for (id candidate in containerCandidates ?: @[]) {
                if (![candidate isKindOfClass:[NSURL class]]) continue;
                NSString *containerPath = [((NSURL *)candidate).path stringByStandardizingPath];
                BOOL validPrefix = [containerPath hasPrefix:@"/private/var/mobile/Containers/Data/Application/"] ||
                                   [containerPath hasPrefix:@"/private/var/mobile/Containers/Shared/AppGroup/"] ||
                                   [containerPath hasPrefix:@"/var/mobile/Containers/Data/Application/"] ||
                                   [containerPath hasPrefix:@"/var/mobile/Containers/Shared/AppGroup/"];
                if (validPrefix && ![containersToRemove containsObject:containerPath]) {
                    [containersToRemove addObject:containerPath];
                }
            }
        }
        NSString *fallbackContainer = find_data_container_for_bundle(bundleID);
        if (fallbackContainer.length && ![containersToRemove containsObject:fallbackContainer]) {
            [containersToRemove addObject:fallbackContainer];
        }
    }

    NSMutableArray<NSString *> *failures = [NSMutableArray array];
    for (NSDictionary *info in appInfos) {
        NSString *appPath = info[@"path"];
        char *argv[] = {(char *)uicachePath.UTF8String, "-u", (char *)appPath.fileSystemRepresentation, NULL};
        NSString *cmdOut = nil;
        int rc = run_command_capture(argv[0], argv, 15, &cmdOut);
        [log appendFormat:@"uicache -u %@ -> rc=%d\n%s\n", appPath, rc, cmdOut.UTF8String ?: ""];
        if (rc != 0) {
            [failures addObject:[NSString stringWithFormat:@"Could not unregister %@ (uicache rc=%d)", appPath, rc]];
        }
    }

    NSString *listOut = nil;
    char *listArgv[] = {(char *)uicachePath.UTF8String, "-l", NULL};
    int listRc = run_command_capture(listArgv[0], listArgv, 15, &listOut);
    NSMutableArray<NSString *> *remaining = [NSMutableArray array];
    if (listRc != 0) {
        [failures addObject:[NSString stringWithFormat:@"uicache -l failed (rc=%d)", listRc]];
    } else {
        for (NSString *bundleID in bundleIDs) {
            if ([listOut rangeOfString:bundleID].location != NSNotFound) {
                [remaining addObject:bundleID];
            }
        }
        if (remaining.count) {
            [failures addObject:[NSString stringWithFormat:@"Still registered after unregister: %@", [remaining componentsJoinedByString:@", "]]];
        }
    }
    [log appendFormat:@"uicache -l -> rc=%d, remaining jailbreak app bundle IDs: %lu\n", listRc, (unsigned long)remaining.count];

    for (NSString *containerPath in containersToRemove) {
        // Only delete paths that are explicitly inside the app container roots.
        BOOL validPrefix = [containerPath hasPrefix:@"/private/var/mobile/Containers/Data/Application/"] ||
                           [containerPath hasPrefix:@"/private/var/mobile/Containers/Shared/AppGroup/"] ||
                           [containerPath hasPrefix:@"/var/mobile/Containers/Data/Application/"] ||
                           [containerPath hasPrefix:@"/var/mobile/Containers/Shared/AppGroup/"];
        if (!validPrefix || [containerPath containsString:@".."]) continue;
        if ([fm fileExistsAtPath:containerPath]) {
            NSError *removeError = nil;
            if ([fm removeItemAtPath:containerPath error:&removeError]) {
                [log appendFormat:@"Removed container: %@\n", containerPath];
            } else {
                [failures addObject:[NSString stringWithFormat:@"Could not remove container %@: %@", containerPath, removeError.localizedDescription]];
            }
        }
    }

    for (NSString *bundleID in bundleIDs) {
        if ([bundleID hasPrefix:@"com.apple."]) continue;
        NSArray<NSString *> *paths = @[
            [@"/var/mobile/Library/Preferences" stringByAppendingPathComponent:[bundleID stringByAppendingString:@".plist"]],
            [@"/var/mobile/Library/Caches" stringByAppendingPathComponent:bundleID],
        ];
        for (NSString *path in paths) {
            if ([fm fileExistsAtPath:path]) {
                NSError *removeError = nil;
                if ([fm removeItemAtPath:path error:&removeError]) {
                    [log appendFormat:@"Removed jailbreak app data: %@\n", path];
                } else {
                    [failures addObject:[NSString stringWithFormat:@"Could not remove %@: %@", path, removeError.localizedDescription]];
                }
            }
        }
    }

    if (failures.count) {
        [log appendFormat:@"PREPARE RESULT: FAILURE\n%@\n", [failures componentsJoinedByString:@"\n"]];
        NSString *logPath = write_dopamine_log(@"jailbreak-removal.log", @"Jailbreak removal", log);
        return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedFinalising
                               userInfo:@{NSLocalizedDescriptionKey:
                                   [NSString stringWithFormat:@"Could not fully unregister jailbreak apps:\n%@\n\nLog: %@",
                                       [failures componentsJoinedByString:@"\n"], logPath ?: @"unavailable"]}];
    }

    [log appendString:@"PREPARE RESULT: SUCCESS\n"];
    NSString *logPath = write_dopamine_log(@"jailbreak-removal.log", @"Jailbreak removal", log);
    NSLog(@"[Dopamine] Jailbreak removal prepared (log: %@)", logPath);
    return nil;
}

- (NSError *)deleteBootstrap
{
    NSMutableString *log = [NSMutableString string];
    NSFileManager *fm = [NSFileManager defaultManager];

    // Resolve the bootstrap path and refuse anything that is not a standard
    // Dopamine rootless bootstrap inside /private/preboot.
    NSString *canonicalRoot = nil;
    if (gSystemInfo.jailbreakInfo.rootPath && gSystemInfo.jailbreakInfo.rootPath[0]) {
        canonicalRoot = [[NSString stringWithUTF8String:gSystemInfo.jailbreakInfo.rootPath] stringByResolvingSymlinksInPath];
    } else {
        char resolved[PATH_MAX];
        if (realpath("/var/jb", resolved)) {
            canonicalRoot = [NSString stringWithUTF8String:resolved];
        }
    }
    NSString *bootstrapParent = nil;
    if (canonicalRoot.length) {
        canonicalRoot = [[canonicalRoot stringByStandardizingPath] copy];
        while (canonicalRoot.length > 1 && [canonicalRoot hasSuffix:@"/"]) {
            canonicalRoot = [canonicalRoot substringToIndex:canonicalRoot.length - 1];
        }
        NSArray<NSString *> *parts = canonicalRoot.pathComponents;
        BOOL safe = (parts.count == 6 &&
                     [parts[1] isEqualToString:@"private"] &&
                     [parts[2] isEqualToString:@"preboot"] &&
                     parts[3].length > 0 &&
                     [parts[4] hasPrefix:@"dopamine-"] &&
                     parts[4].length == 15 &&
                     [parts[5] isEqualToString:@"procursus"]);
        if (!safe) {
            NSString *message = [NSString stringWithFormat:@"Refusing to remove unexpected bootstrap path: %@", canonicalRoot];
            [log appendFormat:@"%@\n", message];
            NSString *logPath = write_dopamine_log(@"jailbreak-removal.log", @"Jailbreak removal", log);
            return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedFinalising
                                   userInfo:@{NSLocalizedDescriptionKey:
                                       [NSString stringWithFormat:@"%@\nLog: %@", message, logPath ?: @"unavailable"]}];
        }
        bootstrapParent = [canonicalRoot stringByDeletingLastPathComponent];
        [log appendFormat:@"Bootstrap root: %@\n", canonicalRoot];
    } else {
        [log appendString:@"No bootstrap root path found (already removed or symlink absent)\n"];
    }

    // Collect jailbreak app bundle IDs and data containers before removing
    // the bootstrap so their containers/preferences do not remain behind.
    NSMutableArray<NSString *> *bundleIDs = [NSMutableArray array];
    NSMutableArray<NSString *> *containers = [NSMutableArray array];
    NSString *appsPath = (gSystemInfo.jailbreakInfo.rootPath || canonicalRoot.length) ? JBROOT_PATH(@"/Applications") : nil;
    NSArray<NSString *> *apps = appsPath ? [fm contentsOfDirectoryAtPath:appsPath error:nil] : nil;
    for (NSString *appName in apps) {
        if (![appName hasSuffix:@".app"]) continue;
        NSDictionary *info = [self jailbreakAppInfoForAppAtPath:[appsPath stringByAppendingPathComponent:appName]];
        NSString *bundleID = info[@"bundleID"];
        if (!bundleID.length) continue;
        [bundleIDs addObject:bundleID];
        NSString *container = find_data_container_for_bundle(bundleID);
        if (container.length && ![containers containsObject:container]) {
            [containers addObject:container];
        }
    }

    NSMutableArray<NSString *> *failures = [NSMutableArray array];
    if (bootstrapParent) {
        NSError *error = [self ensurePrivatePrebootIsWritable];
        if (error) {
            [log appendFormat:@"Preboot remount failed: %@\n", error.localizedDescription];
            NSString *logPath = write_dopamine_log(@"jailbreak-removal.log", @"Jailbreak removal", log);
            return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedRemount
                                   userInfo:@{NSLocalizedDescriptionKey:
                                       [NSString stringWithFormat:@"%@\nLog: %@", error.localizedDescription, logPath ?: @"unavailable"]}];
        }
        if ([fm fileExistsAtPath:bootstrapParent]) {
            NSError *removeError = nil;
            if ([fm removeItemAtPath:bootstrapParent error:&removeError]) {
                [log appendFormat:@"Removed bootstrap: %@\n", bootstrapParent];
            } else {
                [failures addObject:[NSString stringWithFormat:@"Could not remove bootstrap %@: %@", bootstrapParent, removeError.localizedDescription]];
            }
        } else {
            [log appendFormat:@"Bootstrap already absent: %@\n", bootstrapParent];
        }
        // Remove any other orphaned Dopamine bootstraps in the same manifest.
        NSString *prebootManifestDir = [bootstrapParent stringByDeletingLastPathComponent];
        NSArray<NSString *> *prebootEntries = [fm contentsOfDirectoryAtPath:prebootManifestDir error:nil];
        for (NSString *entry in prebootEntries) {
            if (![entry hasPrefix:@"dopamine-"]) continue;
            if ([entry isEqualToString:bootstrapParent.lastPathComponent]) continue;
            NSString *orphanPath = [prebootManifestDir stringByAppendingPathComponent:entry];
            NSError *orphanError = nil;
            if ([fm removeItemAtPath:orphanPath error:&orphanError]) {
                [log appendFormat:@"Removed orphaned bootstrap: %@\n", orphanPath];
            } else {
                [log appendFormat:@"Warning: could not remove orphaned bootstrap %@: %@\n", orphanPath, orphanError.localizedDescription];
            }
        }
    }

    // /var/jb must be a symlink; never remove an unexpected directory.
    struct stat st;
    if (lstat("/var/jb", &st) == 0) {
        if (S_ISLNK(st.st_mode)) {
            if (unlink("/var/jb") == 0 || errno == ENOENT) {
                [log appendString:@"Removed /var/jb symlink\n"];
            } else {
                [failures addObject:[NSString stringWithFormat:@"Could not remove /var/jb symlink: %s", strerror(errno)]];
            }
        } else {
            [failures addObject:@"Refusing to remove /var/jb because it is not a symlink"];
        }
    } else if (errno != ENOENT) {
        [log appendFormat:@"lstat /var/jb warning: %s\n", strerror(errno)];
    } else {
        [log appendString:@"/var/jb symlink already absent\n"];
    }

    // Remove leftover app data containers and per-app preferences.
    for (NSString *containerPath in containers) {
        BOOL validPrefix = [containerPath hasPrefix:@"/private/var/mobile/Containers/Data/Application/"] ||
                           [containerPath hasPrefix:@"/var/mobile/Containers/Data/Application/"];
        if (!validPrefix || [containerPath containsString:@".."]) continue;
        if ([fm fileExistsAtPath:containerPath]) {
            NSError *removeError = nil;
            if ([fm removeItemAtPath:containerPath error:&removeError]) {
                [log appendFormat:@"Removed container: %@\n", containerPath];
            } else {
                [failures addObject:[NSString stringWithFormat:@"Could not remove container %@: %@", containerPath, removeError.localizedDescription]];
            }
        }
    }
    for (NSString *bundleID in bundleIDs) {
        if ([bundleID hasPrefix:@"com.apple."]) continue;
        NSArray<NSString *> *paths = @[
            [@"/var/mobile/Library/Preferences" stringByAppendingPathComponent:[bundleID stringByAppendingString:@".plist"]],
            [@"/var/mobile/Library/Caches" stringByAppendingPathComponent:bundleID],
        ];
        for (NSString *path in paths) {
            if ([fm fileExistsAtPath:path]) {
                NSError *removeError = nil;
                if ([fm removeItemAtPath:path error:&removeError]) {
                    [log appendFormat:@"Removed jailbreak app data: %@\n", path];
                } else {
                    [failures addObject:[NSString stringWithFormat:@"Could not remove %@: %@", path, removeError.localizedDescription]];
                }
            }
        }
    }

    // Temporary bootstrap archive from installation is no longer needed.
    if ([fm fileExistsAtPath:@"/var/tmp/bootstrap.tar"]) {
        NSError *bootTarError = nil;
        if ([fm removeItemAtPath:@"/var/tmp/bootstrap.tar" error:&bootTarError]) {
            [log appendString:@"Removed /var/tmp/bootstrap.tar\n"];
        } else {
            [log appendFormat:@"Warning: could not remove /var/tmp/bootstrap.tar: %@\n", bootTarError.localizedDescription];
        }
    }

    if (bootstrapParent && [fm fileExistsAtPath:bootstrapParent]) {
        [failures addObject:[NSString stringWithFormat:@"Bootstrap still exists: %@", bootstrapParent]];
    }
    if (lstat("/var/jb", &st) == 0) {
        [failures addObject:@"/var/jb still exists"];
    }

    if (failures.count) {
        [log appendFormat:@"REMOVAL RESULT: FAILURE\n%@\n", [failures componentsJoinedByString:@"\n"]];
        NSString *logPath = write_dopamine_log(@"jailbreak-removal.log", @"Jailbreak removal", log);
        return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedFinalising
                               userInfo:@{NSLocalizedDescriptionKey:
                                   [NSString stringWithFormat:@"Jailbreak removal incomplete:\n%@\n\nLog: %@",
                                       [failures componentsJoinedByString:@"\n"], logPath ?: @"unavailable"]}];
    }

    [log appendString:@"REMOVAL RESULT: SUCCESS\n"];
    NSString *logPath = write_dopamine_log(@"jailbreak-removal.log", @"Jailbreak removal", log);
    NSLog(@"[Dopamine] Jailbreak removal complete (log: %@)", logPath);
    return nil;
}

- (void)URLSession:(NSURLSession *)session downloadTask:(NSURLSessionDownloadTask *)downloadTask didWriteData:(int64_t)bytesWritten totalBytesWritten:(int64_t)totalBytesWritten totalBytesExpectedToWrite:(int64_t)totalBytesExpectedToWrite
{
    if (downloadTask == _bootstrapDownloadTask) {
        NSString *sizeString = [NSByteCountFormatter stringFromByteCount:totalBytesWritten countStyle:NSByteCountFormatterCountStyleFile];
        NSString *writtenBytesString = [NSByteCountFormatter stringFromByteCount:totalBytesExpectedToWrite countStyle:NSByteCountFormatterCountStyleFile];
        
        [[DOUIManager sharedInstance] sendLog:[NSString stringWithFormat:@"Downloading Bootstrap (%@/%@)", sizeString, writtenBytesString] debug:NO update:YES];
    }
}

- (void)URLSession:(NSURLSession *)session task:(NSURLSessionTask *)task didCompleteWithError:(NSError *)error
{
    _downloadCompletionBlock(nil, error);
}

- (void)URLSession:(nonnull NSURLSession *)session downloadTask:(nonnull NSURLSessionDownloadTask *)downloadTask didFinishDownloadingToURL:(nonnull NSURL *)location
{
    _downloadCompletionBlock(location, nil);
}

@end
