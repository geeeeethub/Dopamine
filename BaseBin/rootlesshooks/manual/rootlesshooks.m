#import <Foundation/Foundation.h>
#import <mach-o/dyld.h>
#import <substrate.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <libjailbreak/util.h>
#import <sys/param.h>
#import <xpc/xpc.h>
#import <bsm/libbsm.h>
#import <libproc.h>

extern int proc_pidpath_audittoken(audit_token_t *audittoken, void *buffer, uint32_t buffersize);
extern void xpc_connection_get_audit_token(xpc_connection_t connection, audit_token_t *token);

NSString *safe_getExecutablePath(void)
{
	char executablePathC[PATH_MAX];
	uint32_t executablePathCSize = sizeof(executablePathC);
	_NSGetExecutablePath(&executablePathC[0], &executablePathCSize);
	return [NSString stringWithUTF8String:executablePathC];
}

NSString *getProcessName(void)
{
	return safe_getExecutablePath().lastPathComponent;
}

// Do not use the libjailbreak JBROOT_PATH inline macro here: in daemons such
// as lsd, get_jbroot() resolves through gSystemInfo, which is uninitialized
// and returns NULL, leading to a strlcpy(NULL) crash in the entitlement hook.
// jbclient_get_jbroot() talks to the jailbreak server and returns the real
// root path; fall back to realpath(/var/jb) if that lookup fails.
static void rootless_jbroot(char *out, size_t outSize)
{
	static char cached[PATH_MAX];
	static dispatch_once_t once;
	dispatch_once(&once, ^{
		// Resolve /var/jb locally. Do not call into jbserver from lsd: that
		// runs on lsd's XPC work queue and can block while handling requests.
		char resolved[PATH_MAX];
		if (realpath("/var/jb", resolved)) {
			strlcpy(cached, resolved, sizeof(cached));
		} else {
			strlcpy(cached, "/var/jb", sizeof(cached));
		}
		size_t len = strlen(cached);
		while (len > 1 && cached[len - 1] == '/') cached[--len] = '\0';
	});
	strlcpy(out, cached, outSize);
}

static NSString *rootless_string_path(NSString *path)
{
	char root[PATH_MAX];
	rootless_jbroot(root, sizeof(root));
	return [NSString stringWithFormat:@"%s%@", root, path];
}

// ---- uicache.x ----
static BOOL (*orig_registerApplicationDictionary)(id, SEL, NSDictionary *);

static BOOL new_registerApplicationDictionary(id self, SEL _cmd, NSDictionary *dictionary)
{
	SEL containerized = NSSelectorFromString(@"registerContainerizedApplicationWithInfoDictionaries:operationUUID:requestContext:saveObserver:registrationError:");
	if (!dictionary || ![self respondsToSelector:containerized]) {
		return orig_registerApplicationDictionary(self, _cmd, dictionary);
	}
	NSError *error = nil;
	id promise = nil;
	@try {
		promise = ((id (*)(id, SEL, NSArray *, NSUUID *, id, id, NSError **))objc_msgSend)(self, containerized, @[dictionary], [NSUUID UUID], nil, nil, &error);
	} @catch (NSException *exception) {
		NSLog(@"[rootlesshooks] registration of %@ threw %@: %@", dictionary[@"Path"], exception.name, exception.reason);
		return NO;
	}
	if (!promise) {
		NSLog(@"[rootlesshooks] registration of %@ failed: %@", dictionary[@"Path"], error);
		return NO;
	}
	return YES;
}

static void uicacheInit(void)
{
	Class workspaceClass = objc_getClass("LSApplicationWorkspace");
	SEL containerized = NSSelectorFromString(@"registerContainerizedApplicationWithInfoDictionaries:operationUUID:requestContext:saveObserver:registrationError:");
	if (!workspaceClass || !class_getInstanceMethod(workspaceClass, containerized)) return;
	Method method = class_getInstanceMethod(workspaceClass, @selector(registerApplicationDictionary:));
	if (!method) return;
	orig_registerApplicationDictionary = (BOOL (*)(id, SEL, NSDictionary *))method_setImplementation(method, (IMP)new_registerApplicationDictionary);
}

// ---- cfprefsd.x ----
BOOL preferencePlistNeedsRedirection(NSString *plistPath)
{
	if ([plistPath hasPrefix:@"/private/var/mobile/Containers"] || [plistPath hasPrefix:@"/var/db"] || [plistPath hasPrefix:@"/var/jb"]) return NO;
	NSString *plistName = plistPath.lastPathComponent;
	if ([plistName hasPrefix:@"com.apple."] || [plistName hasPrefix:@"systemgroup.com.apple."] || [plistName hasPrefix:@"group.com.apple."]) return NO;
	NSArray *additionalSystemPlistNames = @[
		@".GlobalPreferences.plist", @".GlobalPreferences_m.plist",
		@"bluetoothaudiod.plist", @"NetworkInterfaces.plist", @"OSThermalStatus.plist",
		@"preferences.plist", @"osanalyticshelper.plist", @"UserEventAgent.plist",
		@"wifid.plist", @"dprivacyd.plist", @"silhouette.plist", @"nfcd.plist",
		@"kNPProgressTrackerDomain.plist", @"siriknowledged.plist",
		@"UITextInputContextIdentifiers.plist", @"mobile_storage_proxy.plist",
		@"splashboardd.plist", @"mobile_installation_proxy.plist",
		@"languageassetd.plist", @"ptpcamerad.plist",
		@"com.google.gmp.measurement.monitor.plist", @"com.google.gmp.measurement.plist",
		@"ReportSystemMemory.plist", @"TokenBucketRateLimiter.plist", @"PerfPowerServices.plist",
	];
	return ![additionalSystemPlistNames containsObject:plistName];
}

static BOOL (*orig_CFPrefsGetPathForTriplet)(CFStringRef, CFStringRef, BOOL, CFStringRef, UInt8 *);
static BOOL hook_CFPrefsGetPathForTriplet(CFStringRef bundleIdentifier, CFStringRef user, BOOL byHost, CFStringRef path, UInt8 *buffer)
{
	BOOL orig = orig_CFPrefsGetPathForTriplet(bundleIdentifier, user, byHost, path, buffer);
	if (orig && buffer && !access("/var/jb", F_OK)) {
		NSString *origPath = [NSString stringWithUTF8String:(char *)buffer];
		if (preferencePlistNeedsRedirection(origPath)) {
			strcpy((char *)buffer, "/var/jb");
			strcat((char *)buffer, origPath.UTF8String);
		}
	}
	return orig;
}

static void cfprefsdInit(void)
{
	MSImageRef coreFoundationImage = MSGetImageByName("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation");
	if (coreFoundationImage) {
		void *sym = MSFindSymbol(coreFoundationImage, "__CFPrefsGetPathForTriplet");
		if (sym) MSHookFunction(sym, (void *)hook_CFPrefsGetPathForTriplet, (void **)&orig_CFPrefsGetPathForTriplet);
	}
}

// ---- lsd.x ----
static NSURL *(*orig_LSGetInboxURLForBundleIdentifier)(NSString *);
static NSURL *hook_LSGetInboxURLForBundleIdentifier(NSString *bundleIdentifier)
{
	NSURL *origURL = orig_LSGetInboxURLForBundleIdentifier(bundleIdentifier);
	if (![bundleIdentifier hasPrefix:@"com.apple"] && [origURL.path hasPrefix:@"/var/mobile/Library/Application Support/Containers/"]) {
		return [NSURL fileURLWithPath:rootless_string_path(origURL.path)];
	}
	return origURL;
}

static int (*orig_LSServer_RebuildApplicationDatabases)(void);
static int hook_LSServer_RebuildApplicationDatabases(void)
{
	int r = orig_LSServer_RebuildApplicationDatabases();
	dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
		char root[PATH_MAX];
		rootless_jbroot(root, sizeof(root));
		char uicachePath[PATH_MAX];
		snprintf(uicachePath, sizeof(uicachePath), "%s/usr/bin/uicache", root);
		if (!access(uicachePath, F_OK)) {
			exec_cmd(uicachePath, "-a", NULL);
		}
	});
	return r;
}

static bool token_is_jailbreak_uicache(const audit_token_t *token)
{
	char path[4 * MAXPATHLEN];
	if (!token || proc_pidpath_audittoken((audit_token_t *)token, path, sizeof(path)) <= 0) return false;
	char root[PATH_MAX];
	rootless_jbroot(root, sizeof(root));
	char expected[PATH_MAX];
	snprintf(expected, sizeof(expected), "%s/usr/bin/uicache", root);
	char resolved[PATH_MAX];
	if (realpath(expected, resolved)) strlcpy(expected, resolved, sizeof(expected));
	bool match = strcmp(path, expected) == 0 ||
		strcmp(path, "/var/jb/usr/bin/uicache") == 0;
	if (!match) {
		NSString *p = [NSString stringWithUTF8String:path];
		match = [p hasSuffix:@"/procursus/usr/bin/uicache"];
	}
	if (!match) {
		NSLog(@"[rootlesshooks] uicache entitlement mismatch path=%s expected=%s", path, expected);
	}
	return match;
}

static bool wants_install_results(CFStringRef entitlement)
{
	return entitlement && CFStringCompare(entitlement, CFSTR("com.apple.private.coreservices.can-register-install-results"), 0) == kCFCompareEqualTo;
}

static xpc_object_t (*orig_LSCopyEntitlementValueForAuditToken)(const audit_token_t *, CFStringRef);
static xpc_object_t hook_LSCopyEntitlementValueForAuditToken(const audit_token_t *token, CFStringRef entitlement)
{
	xpc_object_t value = orig_LSCopyEntitlementValueForAuditToken(token, entitlement);
	if (!value && wants_install_results(entitlement) && token_is_jailbreak_uicache(token)) {
		return xpc_bool_create(true);
	}
	return value;
}

static xpc_object_t (*orig_LSCopyEntitlementValueForXPCConnection)(xpc_connection_t, CFStringRef);
static xpc_object_t hook_LSCopyEntitlementValueForXPCConnection(xpc_connection_t connection, CFStringRef entitlement)
{
	xpc_object_t value = orig_LSCopyEntitlementValueForXPCConnection(connection, entitlement);
	if (!value && connection && wants_install_results(entitlement)) {
		audit_token_t token;
		xpc_connection_get_audit_token(connection, &token);
		if (token_is_jailbreak_uicache(&token)) return xpc_bool_create(true);
	}
	return value;
}

static void lsdInit(void)
{
	MSImageRef coreServicesImage = MSGetImageByName("/System/Library/Frameworks/CoreServices.framework/CoreServices");
	if (!coreServicesImage) return;
	void *inbox = MSFindSymbol(coreServicesImage, "__LSGetInboxURLForBundleIdentifier");
	if (inbox) MSHookFunction(inbox, (void *)hook_LSGetInboxURLForBundleIdentifier, (void **)&orig_LSGetInboxURLForBundleIdentifier);
	void *rebuild = MSFindSymbol(coreServicesImage, "__LSServer_RebuildApplicationDatabases");
	if (rebuild) MSHookFunction(rebuild, (void *)hook_LSServer_RebuildApplicationDatabases, (void **)&orig_LSServer_RebuildApplicationDatabases);
	void *copyEntitlement = MSFindSymbol(coreServicesImage, "__LSCopyEntitlementValueForAuditToken");
	void *copyEntitlementXPC = MSFindSymbol(coreServicesImage, "__LSCopyEntitlementValueForXPCConnection");
	NSLog(@"[rootlesshooks] lsd entitlement symbols token=%p xpc=%p", copyEntitlement, copyEntitlementXPC);
	if (copyEntitlement && copyEntitlementXPC) {
		MSHookFunction(copyEntitlement, (void *)hook_LSCopyEntitlementValueForAuditToken, (void **)&orig_LSCopyEntitlementValueForAuditToken);
		MSHookFunction(copyEntitlementXPC, (void *)hook_LSCopyEntitlementValueForXPCConnection, (void **)&orig_LSCopyEntitlementValueForXPCConnection);
	}
}

// ---- SpringBoard.x ----
@interface XBSnapshotContainerIdentity : NSObject
@property (nonatomic, readonly, copy) NSString *bundleIdentifier;
@property (nonatomic, readonly, copy) NSString *snapshotContainerPath;
@end

@interface XBApplicationSnapshot : NSObject
- (XBSnapshotContainerIdentity *)containerIdentity;
- (NSString *)_configureDefaultPathWithinGroupForFormat:(long long)format;
@end

@interface XBApplicationSnapshotManifestImpl : NSObject
+ (long long)_outputFormatForSnapshot:(id)snapshot;
@end

static IMP orig_snapshotContainerPathIMP;
static NSString *hook_snapshotContainerPath(id self, SEL _cmd)
{
	NSString *path = ((NSString *(*)(id, SEL))orig_snapshotContainerPathIMP)(self, _cmd);
	NSString *bundleIdentifier = [(XBSnapshotContainerIdentity *)self bundleIdentifier];
	if ([path hasPrefix:@"/var/mobile/Library/SplashBoard/Snapshots/"] && ![bundleIdentifier hasPrefix:@"com.apple."]) {
		return rootless_string_path(path);
	}
	return path;
}

static IMP orig_saveDataIMP;
static BOOL hook_saveData(id self, SEL _cmd, NSData *data, XBApplicationSnapshot *snapshot)
{
	if (!data.length || !snapshot) {
		return ((BOOL (*)(id, SEL, id, id))orig_saveDataIMP)(self, _cmd, data, snapshot);
	}
	XBSnapshotContainerIdentity *ident = [snapshot containerIdentity];
	if ([ident.bundleIdentifier hasPrefix:@"com.apple."] || ![ident.snapshotContainerPath hasPrefix:rootless_string_path(@"/var/mobile/Library/SplashBoard/Snapshots/")]) {
		return ((BOOL (*)(id, SEL, id, id))orig_saveDataIMP)(self, _cmd, data, snapshot);
	}
	Class cls = object_getClass(self);
	SEL formatSel = @selector(_outputFormatForSnapshot:);
	long long format = ((long long (*)(id, SEL, id))objc_msgSend)((id)cls, formatSel, snapshot);
	NSString *path = [snapshot _configureDefaultPathWithinGroupForFormat:format];
	if (!path) return NO;
	[[NSFileManager defaultManager] createDirectoryAtPath:path.stringByDeletingLastPathComponent withIntermediateDirectories:YES attributes:nil error:nil];
	return [data writeToFile:path options:0 error:nil];
}

static void springboardInit(void)
{
	Class identityClass = objc_getClass("XBSnapshotContainerIdentity");
	if (identityClass) {
		Method m = class_getInstanceMethod(identityClass, @selector(snapshotContainerPath));
		if (m) {
			orig_snapshotContainerPathIMP = method_getImplementation(m);
			method_setImplementation(m, (IMP)hook_snapshotContainerPath);
		}
	}
	Class manifestClass = objc_getClass("XBApplicationSnapshotManifestImpl");
	if (manifestClass) {
		Method m = class_getInstanceMethod(manifestClass, @selector(_imageAccessQueue_saveData:forSnapshot:));
		if (m) {
			orig_saveDataIMP = method_getImplementation(m);
			method_setImplementation(m, (IMP)hook_saveData);
		}
	}
}

static void installdInit(void) {}

__attribute__((constructor)) static void rootlesshooks_ctor(void)
{
	NSString *processName = getProcessName();
	if ([processName isEqualToString:@"cfprefsd"]) {
		cfprefsdInit();
	} else if ([processName isEqualToString:@"SpringBoard"]) {
		springboardInit();
	} else if ([processName isEqualToString:@"uicache"]) {
		uicacheInit();
	} else if ([processName isEqualToString:@"lsd"]) {
		lsdInit();
	}
}
