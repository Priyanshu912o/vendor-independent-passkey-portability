import 'dart:io';

abstract interface class LocalNetworkInfo {
  Future<List<String>> getReachableIpv4Addresses();
}

final class LocalNetworkInfoImpl implements LocalNetworkInfo {
  const LocalNetworkInfoImpl();

  @override
  Future<List<String>> getReachableIpv4Addresses() async {
    try {
      final interfaces = await NetworkInterface.list(
        type: InternetAddressType.IPv4,
        includeLoopback: false,
      );

      final prioritized = <String>[];
      final secondary = <String>[];

      for (final iface in interfaces) {
        final name = iface.name.toLowerCase();
        // Skip cellular/VPN tunnel interfaces that are unreachable on local LAN/Hotspot
        if (name.startsWith('rmnet') ||
            name.startsWith('ccmni') ||
            name.startsWith('tun') ||
            name.startsWith('dummy')) {
          continue;
        }
        final isWifiOrHotspot = name.contains('wlan') ||
            name.contains('ap') ||
            name.contains('swlan') ||
            name.contains('en') ||
            name.contains('eth');

        for (final addr in iface.addresses) {
          if (addr.isLoopback) continue;
          if (isWifiOrHotspot || _isPrivateLan(addr.address)) {
            prioritized.add(addr.address);
          } else {
            secondary.add(addr.address);
          }
        }
      }

      final combined = <String>{...prioritized, ...secondary}.toList();
      return combined;
    } catch (_) {
      return const [];
    }
  }

  bool _isPrivateLan(String ip) {
    return ip.startsWith('192.168.') ||
        ip.startsWith('10.') ||
        ip.startsWith('172.');
  }
}

