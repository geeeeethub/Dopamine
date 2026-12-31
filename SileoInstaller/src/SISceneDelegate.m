#import "SISceneDelegate.h"
#import "SIViewController.h"

@implementation SISceneDelegate

- (void)scene:(UIScene *)scene willConnectToSession:(UISceneSession *)session options:(UISceneConnectionOptions *)connectionOptions
{
	if (![scene isKindOfClass:[UIWindowScene class]]) return;

	UIWindow *window = [[UIWindow alloc] initWithWindowScene:(UIWindowScene *)scene];
	UINavigationController *nav = [[UINavigationController alloc] initWithRootViewController:[[SIViewController alloc] init]];
	window.rootViewController = nav;
	self.window = window;
	[window makeKeyAndVisible];
}

@end
