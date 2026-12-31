#import "SIViewController.h"
#import "SIInstaller.h"

@implementation SIViewController {
	UILabel *_statusLabel;
	UITextView *_logView;
	UIButton *_installButton;
	NSMutableString *_logText;
	BOOL _autoStarted;
}

- (void)viewDidLoad
{
	[super viewDidLoad];

	self.title = @"Sileo Installer";
	self.view.backgroundColor = [UIColor systemBackgroundColor];

	_statusLabel = [[UILabel alloc] init];
	_statusLabel.text = @"Ready.";
	_statusLabel.font = [UIFont preferredFontForTextStyle:UIFontTextStyleHeadline];
	_statusLabel.numberOfLines = 0;
	_statusLabel.textAlignment = NSTextAlignmentCenter;
	_statusLabel.translatesAutoresizingMaskIntoConstraints = NO;

	_installButton = [UIButton buttonWithType:UIButtonTypeSystem];
	[_installButton setTitle:@"Install Sileo" forState:UIControlStateNormal];
	_installButton.titleLabel.font = [UIFont preferredFontForTextStyle:UIFontTextStyleTitle2];
	[_installButton addTarget:self action:@selector(installTapped) forControlEvents:UIControlEventTouchUpInside];
	_installButton.translatesAutoresizingMaskIntoConstraints = NO;

	_logView = [[UITextView alloc] init];
	_logView.editable = NO;
	_logView.selectable = YES;
	_logView.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightRegular];
	_logView.textContainerInset = UIEdgeInsetsMake(8, 8, 8, 8);
	_logView.translatesAutoresizingMaskIntoConstraints = NO;
	_logView.layer.borderColor = [UIColor separatorColor].CGColor;
	_logView.layer.borderWidth = 1.0;
	_logView.layer.cornerRadius = 8.0;

	_logText = [NSMutableString string];

	[self.view addSubview:_statusLabel];
	[self.view addSubview:_installButton];
	[self.view addSubview:_logView];

	UILayoutGuide *guide = self.view.safeAreaLayoutGuide;
	[NSLayoutConstraint activateConstraints:@[
		[_statusLabel.topAnchor constraintEqualToAnchor:guide.topAnchor constant:12],
		[_statusLabel.leadingAnchor constraintEqualToAnchor:guide.leadingAnchor constant:16],
		[_statusLabel.trailingAnchor constraintEqualToAnchor:guide.trailingAnchor constant:-16],

		[_installButton.topAnchor constraintEqualToAnchor:_statusLabel.bottomAnchor constant:12],
		[_installButton.centerXAnchor constraintEqualToAnchor:guide.centerXAnchor],

		[_logView.topAnchor constraintEqualToAnchor:_installButton.bottomAnchor constant:12],
		[_logView.leadingAnchor constraintEqualToAnchor:guide.leadingAnchor constant:16],
		[_logView.trailingAnchor constraintEqualToAnchor:guide.trailingAnchor constant:-16],
		[_logView.bottomAnchor constraintEqualToAnchor:guide.bottomAnchor constant:-12],
	]];
}

- (void)viewDidAppear:(BOOL)animated
{
	[super viewDidAppear:animated];
	if (!_autoStarted) {
		_autoStarted = YES;
		[self installTapped];
	}
}

- (void)appendLogLine:(NSString *)line
{
	[_logText appendFormat:@"%@\n", line ?: @""];
	_logView.text = _logText;
	if (_logText.length > 0) {
		[_logView scrollRangeToVisible:NSMakeRange(_logText.length - 1, 1)];
	}
}

- (void)installTapped
{
	if ([[SIInstaller shared] isInstalling]) return;

	_installButton.enabled = NO;
	_statusLabel.text = @"Installing Sileo...";
	[_logText setString:@""];
	_logView.text = @"";

	[[SIInstaller shared] installWithLog:^(NSString *line) {
		dispatch_async(dispatch_get_main_queue(), ^{
			[self appendLogLine:line];
		});
	} completion:^(BOOL ok, NSString *summary) {
		dispatch_async(dispatch_get_main_queue(), ^{
			self->_installButton.enabled = YES;
			self->_statusLabel.text = summary;
			[self appendLogLine:summary];
		});
	}];
}

@end
