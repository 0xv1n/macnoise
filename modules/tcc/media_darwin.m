//go:build darwin && cgo

#import <AVFoundation/AVFoundation.h>
#import <Foundation/Foundation.h>
#include "media_darwin.h"

static AVMediaType mediaType(int kind) {
    return kind == 0 ? AVMediaTypeVideo : AVMediaTypeAudio;
}

int mediaAuthorizationStatus(int kind) {
    @autoreleasepool {
        return (int)[AVCaptureDevice authorizationStatusForMediaType:mediaType(kind)];
    }
}

int mediaHasUsageDescription(int kind) {
    @autoreleasepool {
        NSString *key = kind == 0 ? @"NSCameraUsageDescription" : @"NSMicrophoneUsageDescription";
        id value = [[NSBundle mainBundle] objectForInfoDictionaryKey:key];
        return [value isKindOfClass:[NSString class]] && [value length] > 0;
    }
}

void mediaRequestAccess(int kind, uint64_t token) {
    @autoreleasepool {
        [AVCaptureDevice requestAccessForMediaType:mediaType(kind) completionHandler:^(BOOL granted) {
            mediaRequestCallback(token, granted ? 1 : 0);
        }];
    }
}
