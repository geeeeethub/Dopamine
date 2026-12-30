#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <objc/message.h>

// iOS 27 removed -[LSApplicationWorkspace registerApplicationDictionary:]. The
// method is still there but only logs "You cannot use ... to register
// applications anymore" and fails, so uicache can no longer add jailbreak apps
// (Sileo included) to the icon cache.
//
// The entry point that still takes the same per-app dictionary is
//   -registerContainerizedApplicationWithInfoDictionaries:operationUUID:
//        requestContext:saveObserver:registrationError:
// which wants an array of those dictionaries and returns an LSRecordPromise,
// or nil with an error. lsd only serves it to clients holding
// com.apple.private.coreservices.can-register-install-results, which uicache
// does not have; the lsd half of this fix (lsd.x) answers that check for it.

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
	}
	@catch (NSException *exception) {
		NSLog(@"[rootlesshooks] registration of %@ threw %@: %@", dictionary[@"Path"], exception.name, exception.reason);
		return NO;
	}
	if (!promise) {
		NSLog(@"[rootlesshooks] registration of %@ failed: %@", dictionary[@"Path"], error);
		return NO;
	}
	return YES;
}

void uicacheInit(void)
{
	Class workspaceClass = objc_getClass("LSApplicationWorkspace");
	SEL containerized = NSSelectorFromString(@"registerContainerizedApplicationWithInfoDictionaries:operationUUID:requestContext:saveObserver:registrationError:");
	// Only where the replacement entry point exists; older systems keep the working original
	if (!workspaceClass || !class_getInstanceMethod(workspaceClass, containerized)) return;

	Method method = class_getInstanceMethod(workspaceClass, @selector(registerApplicationDictionary:));
	if (!method) return;
	orig_registerApplicationDictionary = (BOOL (*)(id, SEL, NSDictionary *))method_setImplementation(method, (IMP)new_registerApplicationDictionary);
}
