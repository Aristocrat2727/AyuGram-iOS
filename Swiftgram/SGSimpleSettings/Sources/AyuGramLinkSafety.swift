import Foundation
import CryptoKit

public enum AyuGramLinkSafety {
    public static let didChange = AyuGramSettings.didChange

    private static let checkKey = "ayugram.links.check"
    private static let scriptGuardKey = "ayugram.links.scriptGuard"
    private static let allowedKey = "ayugram.links.scriptAllowed"
    private static let noticeKey = "ayugram.links.vulnerableNotice"
    private static let miniAppsKey = "ayugram.links.miniAppsAllowed"
    private static let lock = NSLock()
    private static var verdicts: [String: (Bool, Double)] = [:]

    public static let trustedHosts: [String] = ["telegram.org", "t.me", "telegram.me", "telegra.ph", "telesco.pe", "fragment.com", "mapixdev.com", "apple.com", "icloud.com"]

    public static var checkLinks: Bool {
        get {
            return UserDefaults.standard.object(forKey: checkKey) as? Bool ?? true
        }
        set {
            UserDefaults.standard.set(newValue, forKey: checkKey)
            NotificationCenter.default.post(name: didChange, object: nil)
        }
    }

    public static var scriptGuard: Bool {
        get {
            return UserDefaults.standard.object(forKey: scriptGuardKey) as? Bool ?? true
        }
        set {
            UserDefaults.standard.set(newValue, forKey: scriptGuardKey)
            NotificationCenter.default.post(name: didChange, object: nil)
        }
    }

    private static let sessionGuardKey = "ayugram.links.sessionGuard"

    public static var sessionGuard: Bool {
        get {
            return UserDefaults.standard.object(forKey: sessionGuardKey) as? Bool ?? true
        }
        set {
            UserDefaults.standard.set(newValue, forKey: sessionGuardKey)
            NotificationCenter.default.post(name: didChange, object: nil)
        }
    }

    public static var systemVersionText: String {
        let version = ProcessInfo.processInfo.operatingSystemVersion
        return "\(version.majorVersion).\(version.minorVersion)" + (version.patchVersion > 0 ? ".\(version.patchVersion)" : "")
    }

    public static func isVulnerable(major: Int, minor: Int, patch: Int) -> Bool {
        if major >= 27 {
            return false
        }
        if major == 26 {
            return minor < 1
        }
        if major == 18 {
            return minor < 7 || (minor == 7 && patch < 2)
        }
        return major < 18
    }

    public static var isVulnerableSystem: Bool {
        let version = ProcessInfo.processInfo.operatingSystemVersion
        return isVulnerable(major: version.majorVersion, minor: version.minorVersion, patch: version.patchVersion)
    }

    public static func normalizedHost(_ value: String?) -> String? {
        guard var host = value?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(), !host.isEmpty else {
            return nil
        }
        while host.hasSuffix(".") {
            host.removeLast()
        }
        if host.hasPrefix("www.") {
            host = String(host.dropFirst(4))
        }
        guard host.contains("."), !host.hasPrefix("."), !host.contains(".."), host.count <= 253 else {
            return nil
        }
        return host
    }

    public static func isTrusted(host: String) -> Bool {
        return trustedHosts.contains(where: { host == $0 || host.hasSuffix("." + $0) })
    }

    public static var allowedScriptHosts: Set<String> {
        return Set(UserDefaults.standard.stringArray(forKey: allowedKey) ?? [])
    }

    public static func allowScript(host: String) {
        guard let host = normalizedHost(host) else {
            return
        }
        var hosts = allowedScriptHosts
        hosts.insert(host)
        UserDefaults.standard.set(Array(Array(hosts).sorted().suffix(500)), forKey: allowedKey)
        NotificationCenter.default.post(name: didChange, object: nil)
    }

    public static func clearAllowedScripts() {
        UserDefaults.standard.removeObject(forKey: allowedKey)
        NotificationCenter.default.post(name: didChange, object: nil)
    }

    public static func shouldBlockScript(host: String?) -> Bool {
        guard isVulnerableSystem, scriptGuard, let host = normalizedHost(host) else {
            return false
        }
        if isTrusted(host: host) {
            return false
        }
        let allowed = allowedScriptHosts
        return !candidateHosts(host).contains(where: { allowed.contains($0) })
    }

    public static var noticeShown: Bool {
        get {
            return UserDefaults.standard.bool(forKey: noticeKey + "." + systemVersionText)
        }
        set {
            UserDefaults.standard.set(newValue, forKey: noticeKey + "." + systemVersionText)
        }
    }

    public static func shouldWarnMiniApp(botId: Int64) -> Bool {
        return isVulnerableSystem && scriptGuard && !isMiniAppAllowed(botId: botId)
    }

    public static func isMiniAppAllowed(botId: Int64) -> Bool {
        return (UserDefaults.standard.array(forKey: miniAppsKey) as? [NSNumber] ?? []).contains(where: { $0.int64Value == botId })
    }

    public static func allowMiniApp(botId: Int64) {
        var list = UserDefaults.standard.array(forKey: miniAppsKey) as? [NSNumber] ?? []
        if !list.contains(where: { $0.int64Value == botId }) {
            list.append(NSNumber(value: botId))
        }
        UserDefaults.standard.set(Array(list.suffix(500)), forKey: miniAppsKey)
    }

    public static func candidateHosts(_ host: String) -> [String] {
        if host.allSatisfy({ $0.isNumber || $0 == "." }) {
            return [host]
        }
        let labels = host.split(separator: ".").map(String.init)
        guard labels.count >= 2 else {
            return [host]
        }
        var result: [String] = []
        for start in 0 ..< labels.count - 1 {
            result.append(labels[start...].joined(separator: "."))
            if result.count >= 5 {
                break
            }
        }
        return result
    }

    public static func hash(_ host: String) -> String {
        let digest = SHA256.hash(data: Data(("ayugram-link|" + host).utf8))
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    public static func check(url: URL, completion: @escaping (_ dangerous: Bool, _ host: String) -> Void) {
        guard let scheme = url.scheme?.lowercased(), scheme == "http" || scheme == "https", let host = normalizedHost(url.host) else {
            completion(false, url.host ?? "")
            return
        }
        if !checkLinks || isTrusted(host: host) {
            completion(false, host)
            return
        }
        let hashes = candidateHosts(host).map(hash)
        let now = CFAbsoluteTimeGetCurrent()
        lock.lock()
        let cached = verdicts[host]
        lock.unlock()
        if let cached, now - cached.1 < 15 * 60 {
            completion(cached.0, host)
            return
        }
        let prefixes = Set(hashes.map { String($0.prefix(8)) }).sorted().joined(separator: ",")
        guard let request = URL(string: AyuGramSecurity.relayURL + "/links/check?p=" + prefixes) else {
            completion(false, host)
            return
        }
        var urlRequest = URLRequest(url: request, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 2.5)
        urlRequest.httpMethod = "GET"
        URLSession.shared.dataTask(with: urlRequest, completionHandler: { data, response, _ in
            var dangerous = false
            var known = false
            if (response as? HTTPURLResponse)?.statusCode == 200, let data, let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any], let list = object["hashes"] as? [String] {
                known = true
                dangerous = hashes.contains(where: { list.contains($0) })
            }
            if known {
                lock.lock()
                verdicts[host] = (dangerous, CFAbsoluteTimeGetCurrent())
                if verdicts.count > 2000 {
                    verdicts.removeAll()
                }
                lock.unlock()
            }
            DispatchQueue.main.async {
                completion(dangerous, host)
            }
        }).resume()
    }

    public static func currentAddress(completion: @escaping (_ ip: String, _ country: String) -> Void) {
        guard let url = URL(string: AyuGramSecurity.relayURL + "/links/ip") else {
            completion("", "")
            return
        }
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 10.0)
        request.httpMethod = "GET"
        URLSession.shared.dataTask(with: request, completionHandler: { data, response, _ in
            var ip = ""
            var country = ""
            if (response as? HTTPURLResponse)?.statusCode == 200, let data, let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
                ip = object["ip"] as? String ?? ""
                country = object["country"] as? String ?? ""
            }
            DispatchQueue.main.async {
                completion(ip, country)
            }
        }).resume()
    }
}
