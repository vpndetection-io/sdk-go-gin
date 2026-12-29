# [<img src="https://s3.vpndetection.io/vpndetection-public/brand/mark.svg" alt="VPNDetection" height="28"/>](https://vpndetection.io/?utm_source=readme&utm_medium=referral&utm_campaign=sdk-go-gin) VPNDetection Gin Middleware

[![Go Reference](https://pkg.go.dev/badge/github.com/vpndetection-io/sdk-go-gin/v3.svg)](https://pkg.go.dev/github.com/vpndetection-io/sdk-go-gin/v3)
[![license](https://img.shields.io/github/license/vpndetection-io/sdk-go-gin.svg)](LICENSE)

Gin middleware that looks each visitor up for a VPN, Tor or a proxy, as long as you set your trusted proxies first, since Gin believes a header from anyone. The answers come from the [VPNDetection](https://vpndetection.io/?utm_source=readme&utm_medium=referral&utm_campaign=sdk-go-gin) API. For the standard library, chi or echo, take [the net/http package](https://github.com/vpndetection-io/sdk-go-nethttp) instead.

## Getting Started

```bash
go get github.com/vpndetection-io/sdk-go-gin/v3
```

It needs Go 1.26 and Gin 1.12, or newer. The code reads your API key from `VPNDETECTION_API_KEY`, and [a free one](https://app.vpndetection.io/auth/signup?utm_source=readme&utm_medium=referral&utm_campaign=sdk-go-gin) will do (no card).

Your app texts a login code to any phone number typed into it, and you pay for every text. Someone who gets a cut of every text to certain numbers can write a script that asks for codes to them, from a new address each time. This server refuses Tor, and puts a CAPTCHA in front of anyone on a VPN:

```go
package main

import (
    "log"
    "log/slog"
    "net/http"
    "os"

    "github.com/gin-gonic/gin"
    vpndetectiongin "github.com/vpndetection-io/sdk-go-gin/v3"
    vpndetection "github.com/vpndetection-io/sdk-go/v6"
    "github.com/vpndetection-io/sdk-go/v6/middleware"
)

// judge says what somebody has to do before we text them.
func judge(visitor *vpndetectiongin.Lookup) string {
    switch {
    case visitor == nil || visitor.Result == nil: // nobody could say
        return "record"
    case vpndetection.BoolValue(visitor.Result.IsRelay): // an iPhone, or an office
        return "allow"
    case vpndetection.BoolValue(visitor.Result.IsVpn):
        return "ask"
    }
    return "allow"
}

func sendCode(c *gin.Context) {
    visitor := vpndetectiongin.FromContext(c)
    switch judge(visitor) {
    case "ask":
        c.JSON(http.StatusForbidden, gin.H{"next": "captcha"})
        return
    case "record":
        slog.Warn("code sent unchecked", "visitor", visitor)
    }
    c.JSON(http.StatusOK, gin.H{"sent": true}) // text the code here
}

func main() {
    router := gin.Default()
    if err := router.SetTrustedProxies(nil); err != nil { // nothing runs in front of this server
        log.Fatal(err)
    }

    check := vpndetectiongin.Must(vpndetectiongin.Options{
        Options: middleware.Options[*gin.Context]{
            APIKey:         os.Getenv("VPNDETECTION_API_KEY"),
            BlockCondition: middleware.Conditions{{"is_tor": true}},
        },
    })
    router.POST("/codes", check, sendCode)
    log.Fatal(router.Run(":8080"))
}
```

When no answer comes, the code is sent and the log says so, with the reason. A morning with many of those lines is one to look into. `Must` stops the program if the options can't work. `New` hands you the error instead.

## Forge a header, and Gin believes it

`SetTrustedProxies` is what makes the check worth anything. Take it out of the program, start the server, and ask for a code as if you were a Tor node in Copenhagen:

```bash
curl -i -X POST -H "X-Forwarded-For: 185.129.61.1" http://localhost:8080/codes
```

You get `403 Forbidden`. Until you say otherwise, Gin takes every address for a proxy it can trust, so `c.ClientIP()` returned what you typed and the middleware looked that up. The script does the opposite. It puts a clean address in that header, a new one with every request, and a rate limit that counts by `c.ClientIP()` is fooled along with the check. Gin warns you as it starts, though only in debug mode. Put the line back and the same command gets `{"sent":true}`, because now only the connection's own address counts.

## Say what runs in front of Gin

| In front of your server | What to set |
| --- | --- |
| nothing | `router.SetTrustedProxies(nil)` |
| nginx on this machine, with `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;` | `router.SetTrustedProxies([]string{"127.0.0.1", "::1"})` |
| a load balancer that adds the visitor to `X-Forwarded-For` (HAProxy does with `option forwardfor`) | the same, with the addresses it connects from, such as `10.0.0.0/8` |
| a proxy on a Unix socket, with the same `proxy_set_header` line or its like | `router.SetTrustedProxies(nil)`; Gin trusts the socket's peer whatever you set, and takes the entry it wrote |
| Cloudflare, and no way round it | `router.TrustedPlatform = gin.PlatformCloudflare` |
| a proxy with an address like `fe80::1%eth0` | `IPSelector: vpndetectiongin.XFFIPSelector(1)` in the options |

A proxy you trust has to write that header itself. One that passes it on as it came lets the visitor name the address. The last row is for a proxy that Gin misreads, since it can't read an address with a zone. `XFFIPSelector(1)` takes the entry your nearest proxy wrote. It doesn't look at who is connecting, and neither does `TrustedPlatform`, so with either of them, close the port to everyone but the proxy. The address that was looked up is `visitor.IP`.

Use that row too for a proxy that writes each address with its port, such as `45.83.91.1:51234`. The middleware looks it up without the port, but `c.ClientIP()` can't read an `X-Forwarded-For` written that way, so it answers `X-Real-IP`, which the visitor can write, or else the proxy's own address.

If the log says `resolved the client address as 127.0.0.1`, or any other private address, on a live server, a proxy is still missing from the list, and nobody is being checked. [The visitor's address](https://docs.vpndetection.io/get-started/visitor-address?utm_source=readme&utm_medium=referral&utm_campaign=sdk-go-gin) has the longer chains.

## Check one group of routes

```go
account := router.Group("/account", check)
account.POST("/codes", sendCode)
account.POST("/email", changeEmail)
```

Pages that anyone may read stay outside the group and cost no lookups. If you'd rather have the check on everything, call `router.Use(check)` above your routes. Gin silently leaves out the ones you added before it, and `FromContext` is `nil` in them. Mount the same `check` in every place, because the answers it remembers live in it.

## Refuse a visitor before your handler

`BlockCondition` takes pieces of an answer, named as the API names them:

```go
// Tor, and VPNs as well
middleware.Conditions{{"is_tor": true}, {"is_vpn": true}}

// Two VPN services, on a plan that names them
middleware.Conditions{{"vpn": middleware.BlockCondition{
    "provider": middleware.AnyOf("airvpn", "mullvad"),
}}}
```

It can't say "unless": a `false` in a condition is skipped, and `{"is_vpn": false}` alone stops the program at startup, since it would refuse everyone. Write the exception in a handler, like the relay in `judge`.

If your [plan](https://vpndetection.io/pricing?utm_source=readme&utm_medium=referral&utm_campaign=sdk-go-gin) leaves the field out, nobody ever matches. You get a warning that names it, once, or an error on each request with `OnMissingField: middleware.MissingFieldError`. [Block conditions](https://docs.vpndetection.io/get-started/web-apps?utm_source=readme&utm_medium=referral&utm_campaign=sdk-go-gin#what-a-block-condition-can-say) have a section of their own.

For your own refusal, set `OnBlocked`, and abort:

```go
OnBlocked: func(c *gin.Context, visitor *middleware.Lookup) {
    c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "We don't text codes over Tor."})
},
```

With `c.JSON` in place of the abort, Gin goes on to your handler: the visitor reads that they were refused, and the text goes out all the same.

## Leave real crawlers alone

`AllowBots: true` is for a site that refuses bots and still wants to be found in a search. A request that names a crawler is looked up with its `User-Agent`, and Googlebot from an address Google vouches for gets past any condition. Somebody who only borrows the name doesn't. This needs a plan that answers `user_agent`. Each address can bring four different crawler names an hour, so nobody can use up your quota by inventing them.

It lets crawlers past and nobody else, so a condition on `is_hosting` still refuses the iPhones whose privacy relay runs on a server. Write that rule in your handler, after the relay and after a `visitor.Result.UserAgent` whose `Verdict` is `vpndetection.VerdictVerified`.

## When there is no answer

Whatever the reason, your handler runs. Tor gets in along with everybody else, since the condition has nothing to judge. `visitor.Result` is `nil` and `visitor.Err` says what went wrong. For a route where you'd rather refuse a visitor nobody could check, there is `FailClosed: true`.

The middleware writes failures to the log by itself, each sort once a minute at most: a used-up quota or a refused key as an error, and a timeout, a network failure, a rate limit or a server error as a warning. The `slog.Warn` in `sendCode` records each visitor who got a code unchecked. If the log says `unauthorized` or `forbidden`, the key was refused, and every visitor goes unchecked until you fix it.

## How long the check takes

An address you haven't seen in the last hour costs one lookup, and the visitor waits for it, though never longer than 2.5 seconds. There's no second try. When the lookups add up on a busy site, [compare that with a file](https://docs.vpndetection.io/get-started/api-or-database?utm_source=readme&utm_medium=referral&utm_campaign=sdk-go-gin) on your own server.

## Every option

| In `middleware.Options` | Does | Default |
| --- | --- | --- |
| `APIKey` | signs the lookups | |
| `Client` | uses a `*vpndetection.Client` you already have, and its cache, in place of `APIKey` | a new one |
| `IPSelector` | finds the address: `XFFIPSelector`, `HeaderIPSelector`, or your own `func(*gin.Context) string` | `c.ClientIP()` |
| `BlockCondition` | refuses a match with `403` | refuses nobody |
| `AllowBots` | lets verified crawlers in, whatever the condition says | `false` |
| `FailClosed` | refuses a visitor nobody could check | `false` |
| `Skip` | leaves a request alone, with `nil` from `FromContext` | checks them all |
| `OnMissingField` | warns, fails or keeps quiet about a field your plan lacks | `middleware.MissingFieldWarn` |
| `Timeout` | ends the wait for an answer | `2500 * time.Millisecond` |
| `Retries` | tries again; it's an `*int`, so `new(1)` | `0` |
| `Logger` | takes the middleware's log lines, as a `*slog.Logger` | `slog.Default()` |
| `BaseURL` | asks a stand-in for the API, in your tests | the API |

The answers kept are those of the last 10,000 addresses. For more, pass a `Client` you built with a larger `vpndetection.WithCache`.

`OnBlocked` and `OnError` go in `vpndetectiongin.Options`, next to `Options`. `OnError` answers the requests that `MissingFieldError` stops, with a `500` unless you write something else. Other middleware can read the answer from the context, under `vpndetectiongin.ContextKey`.

## Fields your plan leaves out

`nil` in an answer means the field isn't in your plan, and `BoolValue` turns it into the same `false` as a real no. [Which rule needs which plan](https://docs.vpndetection.io/get-started/plans-and-fields?utm_source=readme&utm_medium=referral&utm_campaign=sdk-go-gin#a-missing-field-is-not-false).

## Other Libraries

There are official VPNDetection client libraries available for many languages including PHP, Python, Go, Java, Ruby, and many popular frameworks such as Django, Rails, and Laravel. See our GitHub at https://github.com/vpndetection-io for more.

## About VPNDetection

VPN Detection API: Accurate anonymity detection identifying VPNs, residential proxies, hosting servers, Tor nodes, CDNs, relays and more.

[<picture><source media="(prefers-color-scheme: dark)" srcset="https://s3.vpndetection.io/vpndetection-public/brand/logo-dark.svg"><img src="https://s3.vpndetection.io/vpndetection-public/brand/logo.svg" alt="VPNDetection" height="40"/></picture>](https://vpndetection.io/?utm_source=readme&utm_medium=referral&utm_campaign=sdk-go-gin)

## License

This project is licensed under the [MIT License](LICENSE).
