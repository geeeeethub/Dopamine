#import "SIInstaller.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <spawn.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

// Functions exported by libjailbreak.dylib from the working Ed-dyn build.
// They talk to the running jailbreak (jbserver inside launchd).
extern char *jbclient_get_jbroot(void);
extern bool jbclient_dopamine_is_jailbroken(char **version);
extern int jbclient_dopamine_get_root(void);
extern int jbclient_dopamine_drop_root(void);
extern int jbclient_trust_file_by_path(const char *path);
extern int jbclient_root_set_mac_label(uint64_t slot, uint64_t label, uint64_t *orgLabel);

static NSString *si_trim(NSString *s)
{
	if (!s) return @"";
	return [s stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
}

// Child processes (dpkg, maintainer scripts, uicache) must find the bootstrap
// tools. The app itself runs with the stock PATH, so set a jailbreak PATH.
static char **si_child_env(void)
{
	static char **cached = NULL;
	if (cached) return cached;
	size_t count = 0;
	while (environ[count]) count++;
	char **env = calloc(count + 4, sizeof(char *));
	size_t j = 0;
	for (size_t i = 0; i < count; i++) {
		if (strncmp(environ[i], "PATH=", 5) == 0) continue;
		if (strncmp(environ[i], "HOME=", 5) == 0) continue;
		env[j++] = environ[i];
	}
	env[j++] = (char *)"PATH=/var/jb/usr/bin:/var/jb/usr/sbin:/var/jb/bin:/var/jb/sbin:/usr/bin:/usr/sbin:/bin:/sbin";
	env[j++] = (char *)"HOME=/var/root";
	env[j] = NULL;
	cached = env;
	return env;
}

static int si_run_command(const char *binary, char *const argv[], int timeoutSeconds, NSString **outputOut)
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
	int spawnError = posix_spawn(&pid, binary, &actions, NULL, argv, si_child_env());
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

static NSString *si_installed_version(NSString *root, NSString *identifier)
{
	NSString *statusPath = [root stringByAppendingPathComponent:@"var/lib/dpkg/status"];
	NSString *status = [NSString stringWithContentsOfFile:statusPath encoding:NSUTF8StringEncoding error:nil];
	if (!status) return nil;
	NSString *prefix = [NSString stringWithFormat:@"Package: %@\n", identifier];
	for (NSString *block in [status componentsSeparatedByString:@"\n\n"]) {
		if (![block hasPrefix:prefix]) continue;
		__block NSString *version = nil;
		[block enumerateLinesUsingBlock:^(NSString *line, BOOL *stop) {
			if ([line hasPrefix:@"Version: "]) {
				version = [line substringFromIndex:9];
				*stop = YES;
			}
		}];
		if (version) return version;
	}
	return nil;
}

static BOOL si_set_file_owner_mode(NSString *path, uid_t uid, gid_t gid, mode_t mode)
{
	const char *p = path.fileSystemRepresentation;
	if (chown(p, uid, gid) != 0) return NO;
	if (chmod(p, mode) != 0) return NO;
	struct stat st;
	if (stat(p, &st) != 0) return NO;
	return st.st_uid == uid && st.st_gid == gid && (st.st_mode & 07777) == mode;
}

static BOOL si_copy_file(NSString *src, NSString *dst)
{
	NSFileManager *fm = [NSFileManager defaultManager];
	[fm removeItemAtPath:dst error:nil];
	return [fm copyItemAtPath:src toPath:dst error:nil];
}

// Make /var/jb point to the bootstrap root of the running jailbreak. The
// binaries in the bootstrap use @rpath = /var/jb/usr/lib, so dpkg, uicache and
// killall cannot start when /var/jb is missing or points to an old root.
static BOOL si_ensure_var_jb_symlink(NSString *root, SILogBlock log)
{
	const char *linkPath = "/var/jb";
	struct stat st;
	if (lstat(linkPath, &st) == 0) {
		if (S_ISLNK(st.st_mode)) {
			char target[PATH_MAX];
			ssize_t len = readlink(linkPath, target, sizeof(target) - 1);
			if (len > 0) {
				target[len] = '\0';
				if ([root isEqualToString:[NSString stringWithUTF8String:target]]) {
					log(@"/var/jb symlink is correct");
					return YES;
				}
				log([NSString stringWithFormat:@"/var/jb points to %s, updating it", target]);
			}
			if (unlink(linkPath) != 0) {
				log([NSString stringWithFormat:@"Could not remove /var/jb symlink: %s", strerror(errno)]);
				return NO;
			}
		} else {
			log(@"/var/jb exists but is not a symlink; refusing to remove it");
			return NO;
		}
	} else if (errno != ENOENT) {
		log([NSString stringWithFormat:@"lstat /var/jb failed: %s", strerror(errno)]);
		return NO;
	}

	if (symlink(root.fileSystemRepresentation, linkPath) != 0) {
		log([NSString stringWithFormat:@"Could not create /var/jb symlink: %s", strerror(errno)]);
		return NO;
	}
	log([NSString stringWithFormat:@"/var/jb -> %@", root]);
	return YES;
}

// Restore bootstrap files that dpkg, uicache and killall need to start.
// They are copied unchanged from the Ed-dyn bootstrap at build time and are
// only used when a file is missing or empty.
static void si_repair_bootstrap_files(NSString *root, NSString *bundlePath, SILogBlock log)
{
	NSString *srcRoot = [bundlePath stringByAppendingPathComponent:@"BootstrapFiles"];
	NSFileManager *fm = [NSFileManager defaultManager];
	NSArray<NSString *> *relFiles = @[
		@"usr/bin/dpkg", @"usr/bin/dpkg-deb", @"usr/bin/uicache", @"usr/bin/killall",
		@"usr/bin/dash", @"usr/bin/rm", @"usr/bin/tar", @"usr/bin/diff",
		@"usr/lib/libintl.8.dylib", @"usr/lib/libiosexec.1.dylib",
		@"usr/lib/liblzma.5.dylib", @"usr/lib/libmd.0.dylib",
		@"usr/lib/libz-ng.2.1.6.dylib", @"usr/lib/libzstd.1.5.5.dylib",
		@"usr/lib/libedit.0.dylib", @"usr/lib/libncursesw.6.dylib"
	];
	for (NSString *rel in relFiles) {
		NSString *src = [srcRoot stringByAppendingPathComponent:rel];
		NSString *dst = [root stringByAppendingPathComponent:rel];
		struct stat sst, dstst;
		if (stat(src.fileSystemRepresentation, &sst) != 0) continue;
		if (lstat(dst.fileSystemRepresentation, &dstst) == 0 && S_ISREG(dstst.st_mode) && dstst.st_size > 0) continue;
		[fm createDirectoryAtPath:[dst stringByDeletingLastPathComponent] withIntermediateDirectories:YES attributes:nil error:nil];
		if (lstat(dst.fileSystemRepresentation, &dstst) == 0 && !S_ISREG(dstst.st_mode)) continue;
		[fm removeItemAtPath:dst error:nil];
		NSError *err = nil;
		if (![fm copyItemAtPath:src toPath:dst error:&err]) {
			log([NSString stringWithFormat:@"Could not restore %@: %@", rel, err.localizedDescription ?: @"unknown error"]);
			continue;
		}
		chown(dst.fileSystemRepresentation, 0, 0);
		chmod(dst.fileSystemRepresentation, 0755);
		jbclient_trust_file_by_path(dst.fileSystemRepresentation);
		log([NSString stringWithFormat:@"Restored missing bootstrap file: %@", rel]);
	}

	NSArray<NSArray<NSString *> *> *links = @[
		@[@"usr/lib/libz-ng.2.dylib", @"libz-ng.2.1.6.dylib"],
		@[@"usr/lib/libzstd.1.dylib", @"libzstd.1.5.5.dylib"],
		@[@"usr/bin/sh", @"/var/jb/usr/bin/dash"],
	];
	for (NSArray<NSString *> *link in links) {
		NSString *rel = link[0];
		NSString *dst = [root stringByAppendingPathComponent:rel];
		struct stat dstst;
		if (lstat(dst.fileSystemRepresentation, &dstst) == 0) continue;
		[fm createDirectoryAtPath:[dst stringByDeletingLastPathComponent] withIntermediateDirectories:YES attributes:nil error:nil];
		if (symlink(link[1].fileSystemRepresentation, dst.fileSystemRepresentation) == 0) {
			log([NSString stringWithFormat:@"Restored bootstrap symlink: %@ -> %@", rel, link[1]]);
		} else {
			log([NSString stringWithFormat:@"Could not restore symlink %@: %s", rel, strerror(errno)]);
		}
	}
}

@implementation SIInstaller {
	dispatch_queue_t _queue;
	BOOL _installing;
}

+ (instancetype)shared
{
	static SIInstaller *shared = nil;
	static dispatch_once_t onceToken;
	dispatch_once(&onceToken, ^{
		shared = [[SIInstaller alloc] init];
	});
	return shared;
}

- (instancetype)init
{
	self = [super init];
	if (self) {
		_queue = dispatch_queue_create("com.opa334.Dopamine.sileoinstaller", DISPATCH_QUEUE_SERIAL);
	}
	return self;
}

- (BOOL)isInstalling
{
	return _installing;
}

- (void)installWithLog:(SILogBlock)logBlock completion:(SICompletionBlock)completion
{
	if (_installing) return;
	_installing = YES;

	dispatch_async(_queue, ^{
		NSMutableString *fullLog = [NSMutableString string];
		NSMutableArray<NSString *> *failures = [NSMutableArray array];

		SILogBlock log = ^(NSString *line) {
			NSString *text = line ?: @"";
			[fullLog appendFormat:@"%@\n", text];
			NSLog(@"[SileoInstaller] %@", text);
			if (logBlock) logBlock(text);
		};

		__block BOOL finished = NO;
		void (^finish)(BOOL, NSString *) = ^(BOOL ok, NSString *summary) {
			if (finished) return;
			finished = YES;
			[fullLog appendFormat:@"\n%@\nRESULT: %@\n", summary ?: @"", ok ? @"SUCCESS" : @"FAILURE"];
			// Save the log after root is dropped, so the file stays owned by mobile.
			NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
			if (docs.length) {
				[fullLog writeToFile:[docs stringByAppendingPathComponent:@"sileo-installer.log"] atomically:YES encoding:NSUTF8StringEncoding error:nil];
			}
			self->_installing = NO;
			if (completion) completion(ok, summary);
		};

		const char *jbrootC = jbclient_get_jbroot();
		if (!jbrootC || jbrootC[0] == '\0') {
			log(@"Jailbreak root not found");
			finish(NO, @"Jailbreak is not running. Jailbreak the device first, then open this app again.");
			return;
		}
		NSString *root = [NSString stringWithUTF8String:jbrootC];
		log([NSString stringWithFormat:@"Jailbreak root: %@", root]);

		char *jbVersion = NULL;
		if (!jbclient_dopamine_is_jailbroken(&jbVersion)) {
			log(@"Jailbreak does not accept this app as the Dopamine app");
			finish(NO, @"The running jailbreak does not trust this app. It must use bundle id com.opa334.Dopamine and start while the jailbreak is active.");
			return;
		}
		log([NSString stringWithFormat:@"Jailbreak is running (version: %s)", jbVersion ?: "unknown"]);
		free(jbVersion);

		int rootRc = jbclient_dopamine_get_root();
		if (rootRc != 0) {
			log([NSString stringWithFormat:@"jbclient_dopamine_get_root -> %d", rootRc]);
			finish(NO, @"Could not get root from the running jailbreak.");
			return;
		}
		log([NSString stringWithFormat:@"Got root: uid=%u euid=%u", getuid(), geteuid()]);

		uint64_t labelBackup = 0;
		int unsandboxRc = jbclient_root_set_mac_label(1, (uint64_t)-1, &labelBackup);
		log([NSString stringWithFormat:@"Remove sandbox -> %d", unsandboxRc]);

		__block BOOL rootDropped = NO;
		void (^dropRoot)(void) = ^{
			if (rootDropped) return;
			rootDropped = YES;
			if (unsandboxRc == 0) {
				uint64_t ignored = 0;
				int rc = jbclient_root_set_mac_label(1, labelBackup, &ignored);
				log([NSString stringWithFormat:@"Restore sandbox label -> %d", rc]);
			}
			int rc = jbclient_dopamine_drop_root();
			log([NSString stringWithFormat:@"Drop root -> %d", rc]);
		};

		NSFileManager *fm = [NSFileManager defaultManager];
		NSString *bundlePath = [NSBundle mainBundle].bundlePath;

		NSString *dpkg = [root stringByAppendingPathComponent:@"usr/bin/dpkg"];
		NSString *uicache = [root stringByAppendingPathComponent:@"usr/bin/uicache"];
		NSString *killall = [root stringByAppendingPathComponent:@"usr/bin/killall"];
		NSString *appsDir = [root stringByAppendingPathComponent:@"Applications"];
		NSString *sileoApp = [appsDir stringByAppendingPathComponent:@"Sileo.app"];
		NSString *sileoExec = [sileoApp stringByAppendingPathComponent:@"Sileo"];
		NSString *helperDst = [sileoApp stringByAppendingPathComponent:@"giveMeRoot"];

		NSString *sileoDebSrc = [bundlePath stringByAppendingPathComponent:@"sileo.deb"];
		NSString *keyringDebSrc = [bundlePath stringByAppendingPathComponent:@"dhinakg-keyring.deb"];
		NSString *helperSrc = [bundlePath stringByAppendingPathComponent:@"giveMeRoot-sileo-fixed.bin"];

		BOOL bundleOK = YES;
		for (NSString *res in @[sileoDebSrc, keyringDebSrc, helperSrc]) {
			if (![fm fileExistsAtPath:res]) {
				log([NSString stringWithFormat:@"Missing bundled file: %@", res]);
				bundleOK = NO;
			}
		}
		if (!bundleOK) {
			dropRoot();
			finish(NO, @"The app bundle is missing Sileo files. Build and sign the IPA again.");
			return;
		}

		BOOL varJbOK = si_ensure_var_jb_symlink(root, log);
		if (!varJbOK) {
			log(@"Warning: /var/jb is not correct; bootstrap tools may not start");
		}
		si_repair_bootstrap_files(root, bundlePath, log);
		struct stat zst;
		BOOL libzOK = stat("/var/jb/usr/lib/libz-ng.2.dylib", &zst) == 0;
		BOOL dpkgOK = stat("/var/jb/usr/bin/dpkg", &zst) == 0;
		BOOL shOK = stat("/var/jb/usr/bin/sh", &zst) == 0;
		BOOL dpkgDebOK = stat("/var/jb/usr/bin/dpkg-deb", &zst) == 0;
		log([NSString stringWithFormat:@"Bootstrap check: dpkg=%s libz-ng=%s sh=%s dpkg-deb=%s", dpkgOK ? "yes" : "NO", libzOK ? "yes" : "NO", shOK ? "yes" : "NO", dpkgDebOK ? "yes" : "NO"]);
		if (!libzOK) {
			[failures addObject:@"Bootstrap is incomplete: /var/jb/usr/lib/libz-ng.2.dylib is missing"];
		}

		log([NSString stringWithFormat:@"Trust dpkg -> %d", jbclient_trust_file_by_path(dpkg.fileSystemRepresentation)]);
		log([NSString stringWithFormat:@"Trust uicache -> %d", jbclient_trust_file_by_path(uicache.fileSystemRepresentation)]);
		log([NSString stringWithFormat:@"Trust killall -> %d", jbclient_trust_file_by_path(killall.fileSystemRepresentation)]);

		NSString *stageDir = [root stringByAppendingPathComponent:[NSString stringWithFormat:@"tmp/sileo-installer-%d", getpid()]];
		[fm removeItemAtPath:stageDir error:nil];
		[fm createDirectoryAtPath:stageDir withIntermediateDirectories:YES attributes:nil error:nil];

		// Install the bundled jailbreak packages that Dopamine installs during
		// bootstrap, when they are missing. Sileo packages like libkrw0 need
		// libkrw0-dopamine, which provides the libkrw0-plugin dependency.
		NSMutableArray<NSArray<NSString *> *> *bundledPackages = [NSMutableArray arrayWithArray:@[
			@[@"libkrw-dopamine.deb", @"libkrw0-dopamine"],
			@[@"libroot.deb", @"libroot-dopamine"],
			@[@"basebin-link.deb", @"dopamine-basebin-link"],
		]];
		// Dopamine also installs launchctl on iOS 19 and later.
		if (NSProcessInfo.processInfo.operatingSystemVersion.majorVersion >= 19) {
			[bundledPackages addObject:@[@"launchctl_1_1.2.0_iphoneos-arm64.deb", @"launchctl"]];
		}
		for (NSArray<NSString *> *pkg in bundledPackages) {
			NSString *debName = pkg[0];
			NSString *identifier = pkg[1];
			if (si_installed_version(root, identifier)) {
				log([NSString stringWithFormat:@"%@ already installed", identifier]);
				continue;
			}
			NSString *debSrc = [bundlePath stringByAppendingPathComponent:debName];
			NSString *debDst = [stageDir stringByAppendingPathComponent:debName];
			if (!si_copy_file(debSrc, debDst)) {
				log([NSString stringWithFormat:@"Missing bundled package: %@", debName]);
				if ([identifier isEqualToString:@"libkrw0-dopamine"]) {
					[failures addObject:@"Could not copy libkrw-dopamine.deb"];
				}
				continue;
			}
			chmod(debDst.fileSystemRepresentation, 0644);
			NSString *out = nil;
			char *argv[] = {(char *)dpkg.fileSystemRepresentation, "-i", (char *)debDst.fileSystemRepresentation, NULL};
			int rc = si_run_command(dpkg.fileSystemRepresentation, argv, 60, &out);
			log([NSString stringWithFormat:@"dpkg -i %@ -> rc=%d", debName, rc]);
			if (out.length) log(si_trim(out));
			if (rc != 0 && [identifier isEqualToString:@"libkrw0-dopamine"]) {
				[failures addObject:[NSString stringWithFormat:@"libkrw0-dopamine install failed (rc=%d)", rc]];
			}
		}

		NSString *sileoDeb = [stageDir stringByAppendingPathComponent:@"sileo.deb"];
		NSString *keyringDeb = [stageDir stringByAppendingPathComponent:@"dhinakg-keyring.deb"];
		BOOL staged = si_copy_file(sileoDebSrc, sileoDeb) && si_copy_file(keyringDebSrc, keyringDeb);
		if (!staged) {
			log(@"Failed to copy packages to the bootstrap");
			[fm removeItemAtPath:stageDir error:nil];
			dropRoot();
			finish(NO, @"Failed to copy Sileo packages to the bootstrap.");
			return;
		}
		chmod(sileoDeb.fileSystemRepresentation, 0644);
		chmod(keyringDeb.fileSystemRepresentation, 0644);

		NSString *keyringVer = si_installed_version(root, @"dhinakg-keyring");
		if (!keyringVer) {
			NSString *out = nil;
			char *argv[] = {(char *)dpkg.fileSystemRepresentation, "-i", (char *)keyringDeb.fileSystemRepresentation, NULL};
			int rc = si_run_command(dpkg.fileSystemRepresentation, argv, 60, &out);
			log([NSString stringWithFormat:@"dpkg -i dhinakg-keyring -> rc=%d", rc]);
			if (out.length) log(si_trim(out));
			if (rc != 0) [failures addObject:[NSString stringWithFormat:@"dhinakg-keyring install failed (rc=%d)", rc]];
		} else {
			log([NSString stringWithFormat:@"dhinakg-keyring already installed (%@)", keyringVer]);
		}

		NSString *sileoVerBefore = si_installed_version(root, @"org.coolstar.sileo");
		log([NSString stringWithFormat:@"Sileo before install: %@", sileoVerBefore ?: @"not installed"]);
		{
			NSString *out = nil;
			char *argv[] = {(char *)dpkg.fileSystemRepresentation, "-i", (char *)sileoDeb.fileSystemRepresentation, NULL};
			int rc = si_run_command(dpkg.fileSystemRepresentation, argv, 180, &out);
			log([NSString stringWithFormat:@"dpkg -i sileo.deb -> rc=%d", rc]);
			if (out.length) log(si_trim(out));
			if (rc != 0) [failures addObject:[NSString stringWithFormat:@"sileo.deb install failed (rc=%d)", rc]];
		}
		NSString *sileoVer = si_installed_version(root, @"org.coolstar.sileo");
		log([NSString stringWithFormat:@"Sileo installed version: %@", sileoVer ?: @"MISSING"]);

		if ([fm fileExistsAtPath:sileoExec]) {
			si_set_file_owner_mode(sileoExec, 0, 0, 0755);
			log([NSString stringWithFormat:@"Trust Sileo executable -> %d", jbclient_trust_file_by_path(sileoExec.fileSystemRepresentation)]);
		}

		BOOL helperCopied = si_copy_file(helperSrc, helperDst);
		BOOL helperMode = helperCopied && si_set_file_owner_mode(helperDst, 0, 0, 04755);
		log([NSString stringWithFormat:@"giveMeRoot helper: copied=%s setuidRoot=%s", helperCopied ? "yes" : "NO", helperMode ? "yes" : "NO"]);
		if (!helperCopied) {
			[failures addObject:@"Could not copy the giveMeRoot helper"];
		} else if (!helperMode) {
			[failures addObject:@"Could not set the giveMeRoot helper to root 4755"];
		} else {
			log([NSString stringWithFormat:@"Trust giveMeRoot helper -> %d", jbclient_trust_file_by_path(helperDst.fileSystemRepresentation)]);
		}

		// Sileo copies package indexes here while running as mobile.
		NSString *sileoListsDir = [root stringByAppendingPathComponent:@"var/lib/apt/sileolists"];
		[fm createDirectoryAtPath:sileoListsDir withIntermediateDirectories:YES attributes:nil error:nil];
		chown(sileoListsDir.fileSystemRepresentation, 501, 501);
		chmod(sileoListsDir.fileSystemRepresentation, 0755);

		// Register every jailbreak app. On iOS 27 lsd may still be the stock
		// process until it is restarted, so retry with a lsd restart.
		NSArray<NSString *> *apps = [fm contentsOfDirectoryAtPath:appsDir error:nil] ?: @[];
		BOOL sileoRegistered = NO;
		BOOL listContainsSileo = NO;
		int listRc = -1;
		for (int attempt = 0; attempt < 3; attempt++) {
			BOOL sileoRc0 = NO;
			for (NSString *appName in apps) {
				if (![appName hasSuffix:@".app"]) continue;
				NSString *appPath = [appsDir stringByAppendingPathComponent:appName];
				char *argv[] = {(char *)uicache.fileSystemRepresentation, "-p", (char *)appPath.fileSystemRepresentation, NULL};
				NSString *out = nil;
				int rc = si_run_command(uicache.fileSystemRepresentation, argv, 15, &out);
				if ([appName isEqualToString:@"Sileo.app"]) {
					sileoRc0 = (rc == 0);
					log([NSString stringWithFormat:@"[attempt %d] uicache -p Sileo.app -> rc=%d %@", attempt + 1, rc, si_trim(out)]);
				}
			}
			NSString *listOut = nil;
			char *listArgv[] = {(char *)uicache.fileSystemRepresentation, "-l", NULL};
			listRc = si_run_command(uicache.fileSystemRepresentation, listArgv, 15, &listOut);
			listContainsSileo = listOut.length > 0 &&
				[listOut rangeOfString:@"org.coolstar.SileoStore"].location != NSNotFound &&
				[listOut rangeOfString:@"Sileo.app"].location != NSNotFound;
			log([NSString stringWithFormat:@"[attempt %d] uicache -l -> rc=%d, contains Sileo: %s", attempt + 1, listRc, listContainsSileo ? "yes" : "NO"]);
			if (sileoRc0 && listRc == 0 && listContainsSileo) {
				sileoRegistered = YES;
				break;
			}
			if (attempt < 2) {
				char *killArgv[] = {(char *)killall.fileSystemRepresentation, "-9", "lsd", NULL};
				NSString *killOut = nil;
				int killRc = si_run_command(killall.fileSystemRepresentation, killArgv, 5, &killOut);
				log([NSString stringWithFormat:@"[retry %d] restart lsd -> rc=%d", attempt + 1, killRc]);
				usleep(1500000);
			}
		}
		if (!sileoRegistered) {
			[failures addObject:[NSString stringWithFormat:@"Sileo is not registered with uicache/lsd (uicache -l rc=%d)", listRc]];
		}

		[fm removeItemAtPath:stageDir error:nil];

		NSString *finalVer = si_installed_version(root, @"org.coolstar.sileo");
		if (!finalVer) [failures addObject:@"Sileo is not in the dpkg database"];

		struct stat est;
		BOOL execOK = stat(sileoExec.fileSystemRepresentation, &est) == 0 &&
			S_ISREG(est.st_mode) && est.st_size > 0 && (est.st_mode & 0111);
		if (!execOK) [failures addObject:@"Sileo executable is missing, empty, or not executable"];

		struct stat hst;
		BOOL helperOK = stat(helperDst.fileSystemRepresentation, &hst) == 0 &&
			(hst.st_mode & S_ISUID) && hst.st_uid == 0 && hst.st_gid == 0;
		if (!helperOK) [failures addObject:@"Sileo giveMeRoot helper is not setuid root"];

		dropRoot();

		if (failures.count) {
			finish(NO, [NSString stringWithFormat:@"Incomplete: %@", [failures componentsJoinedByString:@"; "]]);
		} else {
			finish(YES, [NSString stringWithFormat:@"Sileo %@ installed. Open Sileo from the Home Screen.", finalVer]);
		}
	});
}

@end
