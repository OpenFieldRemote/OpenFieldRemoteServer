# 09 Client features

**Status:** describes the existing clients in version 0.7.26. The macOS and Android clients are in daily use. The Windows, Linux and iOS clients are previews. The apps are closed source. This page tells an implementer what to expect from the other side.

A feature that is missing here may still exist in the protocol. Every client learns from the signed grant which capabilities a session has.

## Roles

| Platform | Minimum version | Controller | Host |
| --- | --- | --- | --- |
| macOS | 14.0 | yes | yes |
| Windows, x64 and ARM64 | Windows 10 22H2 | yes | yes |
| Linux desktop | Ubuntu 24.04 is the first target | yes | yes |
| iOS and iPadOS | 17.0 | yes | no |
| Android | 8.0 (API 26) | yes | no |
| Browser | secure context with WebSocket, WebCrypto including Ed25519, and IndexedDB | yes | no |

## Controller features

| Feature | macOS | Windows | Linux | iOS | Android | Browser |
| --- | --- | --- | --- | --- | --- | --- |
| View and control | yes | yes | yes | yes | yes | yes |
| Video formats | HEVC, H.264, JPEG | HEVC, H.264, JPEG | HEVC, H.264, JPEG | HEVC, H.264, JPEG | HEVC, H.264, JPEG | HEVC, H.264, JPEG |
| Text clipboard | yes | yes | yes | yes | yes | yes |
| Image clipboard | yes | no | no | no | no | yes, PNG |
| Files, both directions | yes | yes | yes | yes | yes | yes |
| Copy received files to the host's clipboard | yes | no | no | no | no | no |
| Terminal | yes | no | no | no | yes | no |
| Sound from the host | yes | no | no | no | no | no |
| Restart and shut down | yes | yes | no | yes | yes | no |
| Pointer drawn locally | yes | yes | no | yes | yes | no |

HEVC and H.264 depend on a suitable decoder on the device. The browser column describes the session page. The published browser code also contains protocol handlers for terminal, sound, power and wake, but the session page has no controls for them.

No app offers wake or port forwarding, although the protocol has both capabilities.

## Host features

| Feature | macOS | Windows | Linux |
| --- | --- | --- | --- |
| Capture | ScreenCaptureKit | Windows.Graphics.Capture, with older system interfaces as fallback | Desktop portal ScreenCast with PipeWire on Wayland, X11 capture |
| Video encoding | HEVC and H.264 in hardware, JPEG as fallback | HEVC and H.264 through Media Foundation, JPEG as fallback | HEVC and H.264 through GStreamer, JPEG as fallback |
| Input | system input events | `SendInput` | Desktop portal RemoteDesktop with libei on Wayland, XTest on X11 |
| Capabilities the person can allow | screen, control, clipboard, files, terminal, audio, power | screen, control, clipboard, files, power | screen, control, files |
| Privacy screen | yes | yes | no |

* The Windows host works on the desktop of the signed-in user. It does not control the secure desktop of a permission prompt or the sign-in screen.
* The Linux host needs a signed-in desktop session. On Wayland the system asks for permission. A restore token can avoid the question the next time.
* Guests never receive ports, wake or power.

## Behavior of every host

* The main window shows who is connected and lets the person end each session.
* The host releases all pressed keys and buttons when a session ends, loses control or changes its route.
* The host can take away single capabilities while the session continues.
* The person can require a confirmation the first time a device of the same account connects. This is off by default. See [03](03-session-security.md).

### Privacy screen

The macOS and Windows apps can cover the displays of the controlled computer with pictures. The picture sent to the controller leaves the cover out.

* It is off by default.
* It is active only while every session belongs to the owner's account and at least one has the capability `screen`. It ends at once when anybody else connects.
* It stays for 20 seconds after a connection breaks.
* When the person at the computer ends the sessions, the computer is locked before the desktop is uncovered.

It is local to the host. There is no protocol message for it.

## Behavior of every controller

* Coordinates are normalized to the selected display. See [05](05-input-and-data.md).
* Pointer movements may be combined. Clicks, keys, text and scroll steps keep their order.
* The current route is shown as direct or relayed. After a route change the controller releases its keys and requests a key frame.
* Zoom from 1x to 5x changes only the local view.

### Touch

iOS and Android have one touch mode.

| Gesture | Action |
| --- | --- |
| Move one finger | move the pointer |
| Tap | click |
| Hold, then move | drag with the left button |
| Tap with two fingers | right click |
| Move two fingers | scroll |
| Pinch | zoom the local view |
| Tap with three fingers | open the keyboard |

iOS stops network connections of an app in the background after a short time. The app reconnects when it returns to the foreground.

## Storage of the controller's identity key

| Platform | Storage |
| --- | --- |
| iOS | Keychain |
| Windows | file protected with DPAPI |
| Linux | Secret Service |
| macOS, Android | private file, readable by the user or the app only |
| Browser | IndexedDB, private key not extractable |

If the storage of its platform is not available, a client must report an error instead of using a weaker one.

## Source

* Browser client: `internal/webui/static/app.js`, `web_session.js`, `web_touch.js`, `web_input.js`
* Capabilities: `internal/protocol/ws.go`, `internal/relay/hub.go`
* Everything else on this page describes client code, not published.
