#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <WebKit/WebKit.h>
#import "fishhook.h"
#import <arpa/inet.h>
#import <netdb.h>
#import <sys/socket.h>

static NSString *customIP = @"192.168.1.241"; // IP កុំព្យូទ័ររបស់អ្នក
static int customUDPPort = 20013;

void sendLogToServer(NSString *type, NSString *data) {
    if (!data || [data containsString:customIP]) return;
    
    NSString *encodedData = [data stringByAddingPercentEncodingWithAllowedCharacters:[NSCharacterSet URLQueryAllowedCharacterSet]];
    NSString *logUrlStr = [NSString stringWithFormat:@"http://%@/log?type=%@&data=%@", customIP, type, encodedData];
    NSURL *logUrl = [NSURL URLWithString:logUrlStr];
    
    if (logUrl) {
        NSURLSessionDataTask *task = [[NSURLSession sharedSession] dataTaskWithURL:logUrl];
        [task resume];
    }
}

BOOL isGameDomain(NSString *host) {
    if (!host) return NO;
    NSString *h = [host lowercaseString];
    return [h containsString:@"mirae-labs.com"] || 
           [h containsString:@"roslegacy.net"] || 
           [h containsString:@"roskhmer.net"] ||
           [h containsString:@"netease.com"] ||
           [h containsString:@"easebar.com"] ||
           [h containsString:@"163.com"] ||
           [h containsString:@"h45na"];
}

static BOOL isExternalIPv4(struct in_addr addr) {
    uint32_t ip = ntohl(addr.s_addr);
    if (ip == 0) return NO;                            // 0.0.0.0
    if ((ip >> 24) == 127) return NO;                  // 127.0.0.0/8
    if ((ip >> 16) == ((192 << 8) | 168)) return NO;   // 192.168.0.0/16
    if ((ip >> 24) == 10) return NO;                   // 10.0.0.0/8
    if ((ip >> 20) == ((172 << 4) | 1)) return NO;     // 172.16.0.0/12
    if ((ip >> 16) == ((169 << 8) | 254)) return NO;   // 169.254.0.0/16
    return YES;
}

// ១. Hook getaddrinfo (DNS)
int (*orig_getaddrinfo)(const char *nodename, const char *servname, const struct addrinfo *hints, struct addrinfo **res);
int my_getaddrinfo(const char *nodename, const char *servname, const struct addrinfo *hints, struct addrinfo **res) {
    if (nodename && customIP) {
        NSString *nodeStr = [NSString stringWithUTF8String:nodename];
        if (isGameDomain(nodeStr)) {
            sendLogToServer(@"DNS", nodeStr);
            return orig_getaddrinfo([customIP UTF8String], servname, hints, res);
        }
    }
    return orig_getaddrinfo(nodename, servname, hints, res);
}

// ២. Hook connect (TCP/UDP Game Server)
int (*orig_connect)(int socket, const struct sockaddr *address, socklen_t address_len);
int my_connect(int socket, const struct sockaddr *address, socklen_t address_len) {
    if (address && address->sa_family == AF_INET) {
        struct sockaddr_in *addr_in = (struct sockaddr_in *)address;
        int port = ntohs(addr_in->sin_port);
        
        if (port != 53 && port != 80 && port != 443 && isExternalIPv4(addr_in->sin_addr)) {
            char origIP[INET_ADDRSTRLEN] = {0};
            inet_ntop(AF_INET, &addr_in->sin_addr, origIP, sizeof(origIP));
            
            struct sockaddr_in new_addr = *addr_in;
            inet_pton(AF_INET, [customIP UTF8String], &new_addr.sin_addr);
            int targetPort = (port == 20015) ? 20015 : customUDPPort;
            new_addr.sin_port = htons(targetPort);
            
            sendLogToServer(@"CONNECT", [NSString stringWithFormat:@"%s:%d -> port %d", origIP, port, targetPort]);
            return orig_connect(socket, (const struct sockaddr *)&new_addr, sizeof(new_addr));
        }
    }
    return orig_connect(socket, address, address_len);
}

// ៣. Hook sendto (UDP Unconnected Packets)
ssize_t (*orig_sendto)(int socket, const void *buffer, size_t length, int flags, const struct sockaddr *dest_addr, socklen_t dest_len);
ssize_t my_sendto(int socket, const void *buffer, size_t length, int flags, const struct sockaddr *dest_addr, socklen_t dest_len) {
    if (dest_addr && dest_addr->sa_family == AF_INET) {
        struct sockaddr_in *addr_in = (struct sockaddr_in *)dest_addr;
        int port = ntohs(addr_in->sin_port);
        
        if (port != 53 && port != 80 && port != 443 && isExternalIPv4(addr_in->sin_addr)) {
            char origIP[INET_ADDRSTRLEN] = {0};
            inet_ntop(AF_INET, &addr_in->sin_addr, origIP, sizeof(origIP));
            
            struct sockaddr_in new_addr = *addr_in;
            inet_pton(AF_INET, [customIP UTF8String], &new_addr.sin_addr);
            int targetPort = (port == 20015) ? 20015 : customUDPPort;
            new_addr.sin_port = htons(targetPort);
            
            static int lastLoggedPort = -1;
            if (lastLoggedPort != port) {
                lastLoggedPort = port;
                sendLogToServer(@"SENDTO", [NSString stringWithFormat:@"%s:%d -> port %d", origIP, port, targetPort]);
            }
            return orig_sendto(socket, buffer, length, flags, (const struct sockaddr *)&new_addr, sizeof(new_addr));
        }
    }
    return orig_sendto(socket, buffer, length, flags, dest_addr, dest_len);
}

// ៤. Hook NSURLSession
@implementation NSURLSession (Redirector)
+ (void)load {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        Class class = [self class];
        SEL originalSelector = @selector(dataTaskWithRequest:completionHandler:);
        SEL swizzledSelector = @selector(redirect_dataTaskWithRequest:completionHandler:);
        Method originalMethod = class_getInstanceMethod(class, originalSelector);
        Method swizzledMethod = class_getInstanceMethod(class, swizzledSelector);
        method_exchangeImplementations(originalMethod, swizzledMethod);
    });
}
- (NSURLSessionDataTask *)redirect_dataTaskWithRequest:(NSURLRequest *)request completionHandler:(void (^)(NSData *data, NSURLResponse *response, NSError *error))completionHandler {
    NSURL *originalURL = request.URL;
    if (originalURL && isGameDomain(originalURL.host)) {
        NSURLComponents *components = [NSURLComponents componentsWithURL:originalURL resolvingAgainstBaseURL:NO];
        components.host = customIP;
        if ([components.scheme isEqualToString:@"https"]) { components.scheme = @"http"; }
        NSMutableURLRequest *newRequest = [request mutableCopy];
        newRequest.URL = components.URL;
        sendLogToServer(@"NSURLSession", originalURL.absoluteString);
        return [self redirect_dataTaskWithRequest:newRequest completionHandler:completionHandler];
    }
    return [self redirect_dataTaskWithRequest:request completionHandler:completionHandler];
}
@end

// ៥. Hook WKWebView
@implementation WKWebView (Redirector)
+ (void)load {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        Class class = [self class];
        SEL originalSelector = @selector(loadRequest:);
        SEL swizzledSelector = @selector(redirect_loadRequest:);
        Method originalMethod = class_getInstanceMethod(class, originalSelector);
        Method swizzledMethod = class_getInstanceMethod(class, swizzledSelector);
        method_exchangeImplementations(originalMethod, swizzledMethod);
    });
}
- (WKNavigation *)redirect_loadRequest:(NSURLRequest *)request {
    sendLogToServer(@"WKWebView_RAW", request.URL.absoluteString);
    NSURL *originalURL = request.URL;
    if (originalURL && isGameDomain(originalURL.host)) {
        NSURLComponents *components = [NSURLComponents componentsWithURL:originalURL resolvingAgainstBaseURL:NO];
        components.host = customIP;
        if ([components.scheme isEqualToString:@"https"]) { components.scheme = @"http"; }
        NSMutableURLRequest *newRequest = [request mutableCopy];
        newRequest.URL = components.URL;
        sendLogToServer(@"WKWebView", originalURL.absoluteString);
        return [self redirect_loadRequest:newRequest];
    }
    return [self redirect_loadRequest:request];
}
@end

__attribute__((constructor))
static void initialize_redirector() {
    struct rebinding rebindings[] = {
        {"getaddrinfo", (void *)my_getaddrinfo, (void **)&orig_getaddrinfo},
        {"connect", (void *)my_connect, (void **)&orig_connect},
        {"sendto", (void *)my_sendto, (void **)&orig_sendto}
    };
    rebind_symbols(rebindings, 3);
}
