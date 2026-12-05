import Foundation
import SwiftSignalKit
internal import TelegramApi

// Public wrapper for the session-import flow: fetches the authorized user's
// own profile via users.getUsers(.inputUserSelf) over the given network.
// Lives in TelegramCore because Network.request is internal to the module —
// SGSessionImport (outside) cannot call it directly.
public func _internal_sessionImportFetchSelf(network: Network) -> Signal<TelegramUser?, NoError> {
    return network.request(Api.functions.users.getUsers(id: [.inputUserSelf]))
    |> map { users -> TelegramUser? in
        for user in users {
            if case let .user(data) = user {
                return TelegramUser(user: .user(data))
            }
        }
        return nil
    }
    |> `catch` { _ -> Signal<TelegramUser?, NoError> in
        return .single(nil)
    }
}
