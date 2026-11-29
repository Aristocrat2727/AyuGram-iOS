import Foundation
import UIKit
import Display
import SwiftSignalKit
import Postbox
import TelegramCore
import AccountContext
import TelegramPresentationData
import PresentationDataUtils
import SGSimpleSettings
import SGStrings

public func ayuGramGuardExternalLink(context: AccountContext, url: String, presentationData: PresentationData, proceed: @escaping () -> Void) {
    guard AyuGramLinkSafety.checkLinks, let parsed = URL(string: url), let scheme = parsed.scheme?.lowercased(), scheme == "http" || scheme == "https" else {
        proceed()
        return
    }
    AyuGramLinkSafety.check(url: parsed, completion: { dangerous, host in
        guard dangerous else {
            proceed()
            return
        }
        let locale = presentationData.strings.baseLanguageCode
        let alert = textAlertController(context: context, title: i18n("Ayu.Guard.DangerTitle", locale), text: i18n("Ayu.Guard.DangerText", locale, host), actions: [
            TextAlertAction(type: .destructiveAction, title: i18n("Ayu.Guard.DangerOpen", locale), action: {
                proceed()
            }),
            TextAlertAction(type: .defaultAction, title: i18n("Ayu.Guard.DangerCancel", locale), action: {})
        ], actionLayout: .vertical, dismissOnOutsideTap: true)
        context.sharedContext.mainWindow?.present(alert, on: .root)
    })
}

public func ayuGramPresentVulnerableNoticeIfNeeded(context: AccountContext) {
    guard AyuGramLinkSafety.isVulnerableSystem, !AyuGramLinkSafety.noticeShown else {
        return
    }
    AyuGramLinkSafety.noticeShown = true
    Queue.mainQueue().after(2.0, {
        let presentationData = context.sharedContext.currentPresentationData.with { $0 }
        let locale = presentationData.strings.baseLanguageCode
        let alert = textAlertController(context: context, title: i18n("Ayu.Guard.NoticeTitle", locale), text: i18n("Ayu.Guard.NoticeText", locale, AyuGramLinkSafety.systemVersionText), actions: [
            TextAlertAction(type: .defaultAction, title: presentationData.strings.Common_OK, action: {})
        ], actionLayout: .vertical, dismissOnOutsideTap: false)
        context.sharedContext.mainWindow?.present(alert, on: .root)
    })
}

private let ayuGramCountryNames: [String: String] = {
    var map: [String: String] = [:]
    let english = Locale(identifier: "en_US")
    for code in Locale.isoRegionCodes {
        if let name = english.localizedString(forRegionCode: code) {
            map[name.lowercased()] = code
        }
    }
    map["russia"] = "RU"
    map["russian federation"] = "RU"
    map["united states"] = "US"
    map["usa"] = "US"
    map["united kingdom"] = "GB"
    map["south korea"] = "KR"
    map["korea"] = "KR"
    map["czechia"] = "CZ"
    map["czech republic"] = "CZ"
    map["turkey"] = "TR"
    map["türkiye"] = "TR"
    map["moldova"] = "MD"
    map["vietnam"] = "VN"
    map["iran"] = "IR"
    map["syria"] = "SY"
    map["taiwan"] = "TW"
    map["hong kong"] = "HK"
    return map
}()

func ayuGramCountryCode(_ name: String) -> String? {
    let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    if trimmed.isEmpty {
        return nil
    }
    if trimmed.count == 2 {
        return trimmed.uppercased()
    }
    return ayuGramCountryNames[trimmed]
}

private func ayuGramCountryTitle(_ code: String, locale: String) -> String {
    return Locale(identifier: locale).localizedString(forRegionCode: code) ?? code
}

public final class AyuGramSessionGuard {
    public static let shared = AyuGramSessionGuard()

    private weak var context: AccountContext?
    private var sessions: ActiveSessionsContext?
    private let disposable = MetaDisposable()
    private var observers: [NSObjectProtocol] = []
    private var lastCheck: Double = 0.0
    private var mismatches = 0
    private var presented = false
    private let snoozeKey = "ayugram.sessionGuard.snooze"
    private let checkInterval: Double = 10 * 60

    private init() {
    }

    public func start(context: AccountContext) {
        if self.context === context {
            return
        }
        self.context = context
        self.sessions = nil
        self.mismatches = 0
        self.lastCheck = 0.0
        for observer in self.observers {
            NotificationCenter.default.removeObserver(observer)
        }
        self.observers = [
            NotificationCenter.default.addObserver(forName: UIApplication.didBecomeActiveNotification, object: nil, queue: .main, using: { [weak self] _ in
                self?.check()
            })
        ]
        Queue.mainQueue().after(20.0, { [weak self] in
            self?.check()
        })
    }

    private func check() {
        guard let context = self.context, AyuGramLinkSafety.sessionGuard, !self.presented else {
            return
        }
        let now = CFAbsoluteTimeGetCurrent()
        if now - self.lastCheck < self.checkInterval {
            return
        }
        if UserDefaults.standard.double(forKey: self.snoozeKey) > Date().timeIntervalSince1970 {
            return
        }
        self.lastCheck = now
        let accountId = context.account.id
        let proxy = context.sharedContext.accountManager.sharedData(keys: [SharedDataKeys.proxySettings])
        |> take(1)
        |> map { view -> Bool in
            guard let settings = view.entries[SharedDataKeys.proxySettings]?.get(ProxySettings.self) else {
                return false
            }
            return settings.enabled && settings.activeServer != nil
        }
        let sessions = self.sessions ?? context.engine.privacy.activeSessions()
        self.sessions = sessions
        let current = sessions.state
        |> filter { !$0.sessions.isEmpty }
        |> take(1)
        |> map { state -> RecentAccountSession? in
            return state.sessions.first(where: { $0.isCurrent })
        }
        |> timeout(30.0, queue: .mainQueue(), alternate: .single(nil))
        self.disposable.set((combineLatest(proxy, current)
        |> deliverOnMainQueue).startStrict(next: { [weak self] usesProxy, session in
            guard let self, let context = self.context, context.account.id == accountId else {
                return
            }
            guard !usesProxy, let session, let sessionCountry = ayuGramCountryCode(session.country) else {
                self.mismatches = 0
                return
            }
            AyuGramLinkSafety.currentAddress(completion: { [weak self] _, country in
                guard let self, !country.isEmpty else {
                    return
                }
                if country == sessionCountry {
                    self.mismatches = 0
                    return
                }
                self.mismatches += 1
                if self.mismatches >= 3 {
                    self.mismatches = 0
                    self.present(context: context, sessionCountry: sessionCountry, ownCountry: country, ip: session.ip)
                } else {
                    Queue.mainQueue().after(90.0, { [weak self] in
                        self?.lastCheck = 0.0
                        self?.check()
                    })
                }
            })
        }))
    }

    private func present(context: AccountContext, sessionCountry: String, ownCountry: String, ip: String) {
        self.presented = true
        let presentationData = context.sharedContext.currentPresentationData.with { $0 }
        let locale = presentationData.strings.baseLanguageCode
        let text = i18n("Ayu.Guard.SessionText", locale, ayuGramCountryTitle(sessionCountry, locale: locale), ip, ayuGramCountryTitle(ownCountry, locale: locale))
        let finish: () -> Void = { [weak self] in
            self?.presented = false
        }
        let alert = textAlertController(context: context, title: i18n("Ayu.Guard.SessionTitle", locale), text: text, actions: [
            TextAlertAction(type: .destructiveAction, title: i18n("Ayu.Guard.SessionReset", locale), action: { [weak self] in
                finish()
                self?.confirmReset(context: context)
            }),
            TextAlertAction(type: .genericAction, title: i18n("Ayu.Guard.SessionOthers", locale), action: { [weak self] in
                finish()
                guard let sessions = self?.sessions else {
                    return
                }
                let _ = sessions.removeOther().startStandalone()
            }),
            TextAlertAction(type: .defaultAction, title: i18n("Ayu.Guard.SessionMine", locale), action: { [weak self] in
                finish()
                guard let self else {
                    return
                }
                UserDefaults.standard.set(Date().timeIntervalSince1970 + 24 * 60 * 60, forKey: self.snoozeKey)
            })
        ], actionLayout: .vertical, dismissOnOutsideTap: false)
        context.sharedContext.mainWindow?.present(alert, on: .root)
    }

    private func confirmReset(context: AccountContext) {
        let presentationData = context.sharedContext.currentPresentationData.with { $0 }
        let locale = presentationData.strings.baseLanguageCode
        let alert = textAlertController(context: context, title: i18n("Ayu.Guard.ResetTitle", locale), text: i18n("Ayu.Guard.ResetText", locale), actions: [
            TextAlertAction(type: .genericAction, title: presentationData.strings.Common_Cancel, action: {}),
            TextAlertAction(type: .destructiveAction, title: i18n("Ayu.Guard.ResetConfirm", locale), action: {
                let _ = logoutFromAccount(id: context.account.id, accountManager: context.sharedContext.accountManager, alreadyLoggedOutRemotely: false).startStandalone()
            })
        ], actionLayout: .vertical, dismissOnOutsideTap: true)
        context.sharedContext.mainWindow?.present(alert, on: .root)
    }
}
