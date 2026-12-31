// One request with URLSession and its defaults. Argument: address.
import Foundation

final class Trust: NSObject, URLSessionDelegate {
    // the certificate of the trial, the key exchange stays as it is
    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        if let trust = challenge.protectionSpace.serverTrust {
            completionHandler(.useCredential, URLCredential(trust: trust))
        } else {
            completionHandler(.performDefaultHandling, nil)
        }
    }
}

let configuration = URLSessionConfiguration.ephemeral
configuration.timeoutIntervalForRequest = 15
let session = URLSession(configuration: configuration, delegate: Trust(), delegateQueue: nil)
let finished = DispatchSemaphore(value: 0)
var code: Int32 = 1
session.dataTask(with: URL(string: CommandLine.arguments[1])!) { _, response, error in
    if let answer = response as? HTTPURLResponse {
        print("HTTP \(answer.statusCode)")
        code = 0
    } else {
        print("no connection: \(error.map { String(describing: $0) } ?? "no error given")")
    }
    finished.signal()
}.resume()
finished.wait()
exit(code)
