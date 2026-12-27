package yggdrasil.bifrost.core.command;

import java.io.IOException;

/** The command ledger on disk is not the one this edge wrote. The message is the rule that found it. */
public final class LedgerUntrusted extends IOException {
    public LedgerUntrusted(String rule) { super(rule); }
}
