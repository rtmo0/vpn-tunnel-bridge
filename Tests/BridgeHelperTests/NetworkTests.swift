import Testing
@testable import bridge_helper

@Suite struct NetworkTests {
    @Test func failedEnableNeverConfirmsProtection() {
        #expect(Firewall.enableToken(.init(status: 1, output: "Token : 42")) == nil)
        #expect(Firewall.enableToken(.init(status: 0, output: "Token : invalid")) == nil)
        #expect(Firewall.enableToken(.init(status: 0, output: "pf enabled\nToken : 42\n")) == "42")
    }

    @Test func killSwitchAllowsBothTunnelsBeforeBlocking() throws {
        let rules = Firewall.Rules(tunnelInterfaces: ["utun2", "utun5"], killSwitch: true)
        let text = Firewall.render(rules)
        let block = try #require(text.range(of: "block drop out quick all"))
        for device in rules.tunnelInterfaces {
            #expect(text[..<block.lowerBound].contains("pass out quick on \(device) all"))
        }
    }
}
