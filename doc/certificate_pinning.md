# Certificate pinning

Certificate pinning makes your app refuse a server that does not have the key or the
authority you expect, even if the device trusts it. It is what stops tools such as Charles or
Burp, which [`trafficInterception`](checks.md#trafficinterception) only reports.

## Create a client

`pinnedHttpClient` returns a `dart:io` `HttpClient` that checks the server
before it sends any request data. The normal certificate checks still run. There
are two ways to pin, and you choose one for each host:

| Your certificate | Use | What is checked |
|---|---|---|
| You hold the server's private key, including a custom certificate you uploaded to a CDN | `pins` | The server's own key |
| A CDN such as Cloudflare creates and renews it | `authorities` | Who issued the certificate |

```dart
HttpClient createClient() => AppSecurityHandler.pinnedHttpClient(
  pins: {
    'api.example.com': {'<current pin>', '<backup pin>'},
  },
  authorities: {
    'cdn.example.com': cdnRootsPem,
  },
);

// dio
final dio = Dio()
  ..httpClientAdapter = IOHttpClientAdapter(createHttpClient: createClient);

// Retrofit uses the same dio
final api = ApiService(dio);

// package:http
final client = IOClient(createClient());
```

Both are optional. Leave them out, or pass null, to get an ordinary
`HttpClient`. A host in both maps must pass both checks.

A blocked connection throws a `HandshakeException`. It is the subclass
`CertificatePinningException` when the key does not match or the host is not
listed. In dio it is the `error` of the `DioException`.

## `pins`: your own key

Run this from a network you trust, without a proxy:

```bash
echo | openssl s_client -connect api.example.com:443 -servername api.example.com 2>/dev/null | openssl x509 -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | openssl base64
```

For the backup pin, create a second private key, keep it offline, and hash it:

```bash
openssl pkey -in backup_key.pem -pubout -outform der | openssl dgst -sha256 -binary | openssl base64
```

Pins are not secret. Private keys are: never put one in the app.

## `authorities`: Cloudflare or another CDN

The CDN can change the key at any renewal, so a pin on the key would lock out
your users. Accept the root certificates of its authorities instead. Put them in
one PEM file, one after the other, and load it as an asset:

```dart
final cdnRootsPem = await rootBundle.loadString('assets/cdn_roots.pem');
```

Include every current root, both RSA and ECDSA, of every authority the CDN can
use, not only the one your host uses today. Each authority can have several. For
Cloudflare the authorities are:

- [Let's Encrypt](https://letsencrypt.org/certificates/)
- [Google Trust Services](https://pki.goog/)
- SSL.com
- Sectigo, for backup certificates

Check Cloudflare's
[current list](https://developers.cloudflare.com/ssl/reference/certificate-authorities/)
before each release. Cloudflare says not to use that list for pinning, so
`authorities` is a trade-off it does not support: if it moves to an authority
that is not in your app, your users are locked out until they update. The way it
[recommends](https://developers.cloudflare.com/ssl/reference/certificate-pinning/)
is to upload a custom certificate, reuse its key on renewal, and pin that key
with `pins`.

This check is weaker than `pins`: a certificate that a listed authority issues
to someone else for your host would be accepted. It still blocks certificates
added to the device, such as those of Charles or Burp.

## Change a key without locking anyone out

1. Create the next key now, and add its pin as the second one of the host.
2. Publish that version, and wait until nearly all users have it. Your server can see which version
   sends a request.
3. Only then put the certificate with the next key on the server.
4. Create another key, add its pin, and take the old pin out in a later version.

If a key is lost or stolen before step 3, switch to the backup key at once. That is what it is for,
so keep it away from the server. Test the change on a test host first: connect with the old version
of your app and with the new one.

There is no way to change the pins from outside, because whoever can send new pins can also send
wrong ones.

## Before you turn it on

- With `pins`, if the key changes and no pin matches, every installed app stops
  connecting until it is updated. Reuse the key when you renew the certificate.
- With either map set, the client blocks plain http, hosts that are not listed,
  and proxies. Users on networks that require a proxy cannot connect.
- Host names must match exactly. `example.com` does not cover `api.example.com`, and `*.example.com`
  is refused with an `ArgumentError`. A redirect needs an entry for each host on the way.
- The certificate must still be valid. A right pin does not help an expired certificate or one for
  another host.
- It covers only requests made with this client. WebViews, native SDKs and
  `Image.network` are not covered. Flutter web is not supported.
- Someone who controls the device can remove the check from the app.
