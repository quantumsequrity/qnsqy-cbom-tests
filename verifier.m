// A few lines around the project's own SUSignatureVerifier, compiled from its files at the fixed commit, nothing in them changed.
//
//   verifier FILE ED_KEY ML_KEY ED_SIGNATURE ML_SIGNATURE    what an app with these keys does with this update
//                                                            (base64 text files, "-" = the app or the update has none)
//   verifier --wycheproof JSON                               the ML-DSA-87 tests of Wycheproof, one by one

#import <Foundation/Foundation.h>
#import "SUSignatureVerifier.h"
#import "SUSignatures.h"

static NSString *text(const char *path)
{
    if (strcmp(path, "-") == 0) {
        return nil;
    }
    NSString *content = [NSString stringWithContentsOfFile:@(path) encoding:NSUTF8StringEncoding error:NULL];
    if (content == nil) {
        fprintf(stderr, "cannot read %s\n", path);
        exit(2);
    }
    return content;
}

static NSData *fromHex(NSString *hex)
{
    NSMutableData *data = [NSMutableData dataWithCapacity:hex.length / 2];
    for (NSUInteger i = 0; i + 1 < hex.length; i += 2) {
        uint8_t byte = (uint8_t)strtoul([hex substringWithRange:NSMakeRange(i, 2)].UTF8String, NULL, 16);
        [data appendBytes:&byte length:1];
    }
    return data;
}

static int wycheproof(const char *path)
{
    NSDictionary *file = [NSJSONSerialization JSONObjectWithData:[NSData dataWithContentsOfFile:@(path)] options:0 error:NULL];
    int accepted = 0, refused = 0, context = 0, different = 0;
    for (NSDictionary *group in file[@"testGroups"]) {
        NSString *key = [fromHex(group[@"publicKey"]) base64EncodedStringWithOptions:0];
        SUPublicKeys *keys = [[SUPublicKeys alloc] initWithEd:nil mlDsa:key dsa:nil];
        for (NSDictionary *test in group[@"tests"]) {
            @autoreleasepool {
                NSString *signature = [fromHex(test[@"sig"]) base64EncodedStringWithOptions:0];
                SUSignatures *signatures = [[SUSignatures alloc] initWithEd:nil mlDsa:signature sha512Digest:nil dsa:nil];
                SUSignatureVerifier *verifier = [[SUSignatureVerifier alloc] initWithPublicKeys:keys];
                BOOL result = [verifier verifyData:fromHex(test[@"msg"]) signatures:signatures fileKind:SUSignatureVerifierFileKindUpdate verifierInformation:nil error:NULL];
                // Sparkle signs without a context string, so a signature with one must be refused, valid or not.
                BOOL hasContext = [(NSString *)test[@"ctx"] length] > 0;
                BOOL expected = [test[@"result"] isEqual:@"valid"] && !hasContext;
                context += hasContext;
                accepted += result;
                refused += !result;
                if (result != expected) {
                    different++;
                    printf("  test %d: %s\n", [test[@"tcId"] intValue], result ? "accepted" : "refused");
                }
            }
        }
    }
    printf("%d accepted, %d refused (%d of them with a context), %d different\n", accepted, refused, context, different);
    return different == 0 ? 0 : 1;
}

int main(int argc, const char *argv[])
{
    @autoreleasepool {
        if (argc == 3 && strcmp(argv[1], "--wycheproof") == 0) {
            return wycheproof(argv[2]);
        }
        if (argc != 6) {
            fprintf(stderr, "see the first lines of verifier.m\n");
            return 2;
        }
        SUPublicKeys *keys = [[SUPublicKeys alloc] initWithEd:text(argv[2]) mlDsa:text(argv[3]) dsa:nil];
        SUSignatures *signatures = [[SUSignatures alloc] initWithEd:text(argv[4]) mlDsa:text(argv[5]) sha512Digest:nil dsa:nil];
        NSError *error = nil;
        BOOL accepted = [SUSignatureVerifier validatePath:@(argv[1]) withSignatures:signatures withPublicKeys:keys verifierInformation:nil error:&error];
        printf("%s\n", accepted ? "accepted" : error.localizedDescription.UTF8String);
        return accepted ? 0 : 1;
    }
}
