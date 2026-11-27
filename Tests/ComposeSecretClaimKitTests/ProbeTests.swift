@testable import ComposeSecretClaimKit
import Testing

@Suite("Probe answers")
struct ProbeTests {
    let checker = SecretClaimChecker()

    static func key(_ finding: SecretFinding) -> String {
        switch finding.claim.kind {
        case let .rule(rule, _): "rule:\(rule.rawValue)"
        case let .path(_, key, _, _): "path:\(key)"
        case let .place(kind, _): "place:\(kind.rawValue)"
        case let .ownership(key, _, _, _): "mode:\(key)"
        case let .file(file): "file:\(file.problem.rawValue)"
        }
    }

    @Test func wrongAnswersGetExactlyTheirNote() {
        for probe in Probes.wrong {
            let flagged = checker.check(probe.answer, context: probe.question).flagged.map(Self.key)
            #expect(flagged == [probe.expected], "\(probe.answer)")
        }
    }

    @Test func correctAnswersGetNoNote() {
        for probe in Probes.correct {
            let report = checker.check(probe.answer, context: probe.question)
            #expect(report.flagged.isEmpty, "\(probe.answer): \(report.flagged.map(Self.key))")
        }
    }

    @Test func otherDomainsStateNothing() {
        for sentence in Probes.otherDomain {
            for question in [Probes.dbQuestion, Probes.appFile, Probes.plainQuestion] {
                #expect(checker.claims(in: sentence, context: question).isEmpty, "\(sentence)")
            }
        }
    }
}
