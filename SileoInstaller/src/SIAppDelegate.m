#import "SIAppDelegate.h"
#import "SISceneDelegate.h"

@implementation SIAppDelegate

- (UISceneConfiguration *)application:(UIApplication *)application
	configurationForConnectingSceneSession:(UISceneSession *)connectingSceneSession
	options:(UISceneConnectionOptions *)options
{
	UISceneConfiguration *config = [[UISceneConfiguration alloc] initWithName:@"Default Configuration"
		sessionRole:connectingSceneSession.role];
	config.delegateClass = [SISceneDelegate class];
	return config;
}

@end
