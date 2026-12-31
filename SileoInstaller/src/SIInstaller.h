#import <Foundation/Foundation.h>

typedef void (^SILogBlock)(NSString *line);
typedef void (^SICompletionBlock)(BOOL ok, NSString *summary);

@interface SIInstaller : NSObject
@property (nonatomic, readonly, getter=isInstalling) BOOL installing;
+ (instancetype)shared;
- (void)installWithLog:(SILogBlock)log completion:(SICompletionBlock)completion;
@end
