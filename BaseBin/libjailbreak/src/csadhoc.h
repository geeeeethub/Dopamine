#ifndef CSADHOC_H
#define CSADHOC_H

// Set CS_ADHOC in the CodeDirectory flags of an ad-hoc signed main executable
// that has neither that flag nor a team identifier.
// Returns 1 if the file was changed, 0 if nothing had to change, -1 on error.
int csadhoc_fix_executable(const char *path);

#endif
