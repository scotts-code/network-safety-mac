# Scope: a network filter for NetGuard (idea, not started)

Status: proposal only. Nothing here is built, and nothing here is decided until
it is logged in `DECISIONS.md` as chosen.

## Why

Two wishes led here:

1. An **offline switch** for every connection on the Mac, so the person does not
   have to unplug Ethernet when leaving the laptop. Today NetGuard can switch
   Wi-Fi off and on (CoreWLAN, no admin rights). It cannot switch off wired or
   USB-tethered connections: as far as we know macOS lets only an administrator
   disable a network service, and the person using it is a standard user.
2. A **traffic view and block list** in the spirit of the old BlackICE: see
   everything connecting to or from this Mac, and block an address.

## What a filter is

Apple's NetworkExtension framework lets an app ship a *content filter* as a
system extension. It sees traffic on the Mac and can allow or block it.

- A **flow (data) provider** sees TCP and UDP connections, one decision per
  connection, and can attribute them to a process.
- A **packet provider** sees individual packets, including types the flow
  provider never sees (ICMP, and link-layer frames such as ARP), but on macOS it
  does not reliably say which process sent a packet, and it can slow traffic.

## What it would and would not give

Would give:
- A live list of connections, by app and by remote address, with allow and block.
- A manual block list; later, automatic blocking of a source that scans this Mac.
- Inbound visibility (port scans, pings) without relying on the capture tool,
  and possibly ARP watching without Wireshark or its capture permissions.
- A "block everything" offline mode that works for any connection type.

Would **not** give:
- Better Wi-Fi control. The filter works on traffic above the radio. Bands,
  channels, joining and leaving networks, monitor mode and deauthentication
  frames are all below it. Those stay with CoreWLAN and the capture tool.
- A hard off switch. Block-everything leaves the interfaces up; it is not the
  same as unplugging. The honest pairing is radio off (CoreWLAN) plus
  block-everything for wired.
- Visibility into every packet on every interface (virtual and VPN interfaces
  behave differently), or into some Apple system traffic.

## How it fits the project rules

| Rule | Effect |
|---|---|
| Apple system frameworks only | Fine, but `NetworkExtension` and `SystemExtensions` must be added to the allowed imports in `Tools/privacy_check.py`. |
| Nothing leaves the Mac | Unchanged. The extension talks to the app over local XPC only. No sockets, no URLs. |
| Passive and defensive | Blocking traffic on this Mac is defensive. Nothing is ever sent to other devices. |
| `DEVELOPMENT_TEAM` empty in the repo | **Conflict.** A system extension must be signed. The team ID would be supplied by a local, uncommitted setting. |
| No personal data in the repo | Unchanged. Block lists and logs stay on the Mac, outside the repo. |

## What it costs

- A paid Apple Developer account and a Developer ID certificate, plus
  notarization. The content-filter entitlement is available to paid developers
  with no separate approval.
- Installing the extension needs a one-time administrator approval, and macOS
  asks again to allow filtering network content. A managed Mac can pre-approve
  both with configuration profiles, which matters for client deployments.
- Performance risk. Packet-level filtering has been reported to cut throughput.
  Start with the flow provider.
- Testing risk. A bug can cut the Mac off from the network, so every phase needs
  a clear off switch and a safe default (allow).

## Phases

0. **Decide and prepare.** Developer account, signing setup kept out of the repo,
   allowed-imports change, decision logged.
1. **Observe only.** Flow provider that reports connections to the app. It
   allows everything. Pure, tested code for grouping and summarizing.
2. **Connections view.** Menu bar list by app and address. No blocking yet.
3. **Blocking.** Manual block by address and by app. Default allow. Visible
   "blocked" count and a one-click "allow all".
4. **Inbound detection.** Packet provider for scans and ARP, feeding the
   existing alert logic. Measure the speed cost before keeping it.
5. **Offline mode.** Radio off plus block-everything, with a clear indicator and
   a safe way back.
6. **Automatic blocking.** Rate-based rules with safeguards (never block the
   gateway, DNS or the local network; expire blocks; log each one). Attacks now
   move faster than a person can click, so this is where the old BlackICE idea
   needs rules, not buttons.
7. **Managed deployment.** Profiles for pre-approval, documented for clients.

## Open questions

- Is the paid developer account worth it before there are clients asking for it?
- Does the offline switch alone justify phase 0 to 3, or is Wi-Fi-only enough
  until the filter is wanted for its own sake?
- Does ARP watching through the packet provider fully replace the capture tool
  for the LAN guard, or only in part?

## Free and open-source distribution

The project is meant to be free and open source. That works for everything
except the filter.

- **Base app (no filter):** needs no paid Apple account. Anyone can build it
  with a free Apple ID. A downloadable build that is not signed with a paid
  account makes macOS warn the user, who must approve it by hand. Removing the
  warning (notarization) is believed to need the paid program; verify before
  promising it.
- **Filter:** Apple does not allow the Network Extension capability on a free
  account, so anyone building the filter from source needs a paid account of
  their own. The alternative is to pay once, sign and notarize a filter build,
  and give it away.
- **If the membership lapses:** builds already signed are expected to keep
  running, because the provisioning profile for a Developer ID build is valid
  for 18 years and a lapse is not a revocation. Apple does not state this for a
  lapse outright, so treat it as likely, not proven. No new signed builds or
  updates are possible until the membership is renewed.
- **Shape:** keep the filter an optional add-on. The base app stays free and
  buildable by anyone. The filter ships as a signed download only if the fee
  is judged worth it.
