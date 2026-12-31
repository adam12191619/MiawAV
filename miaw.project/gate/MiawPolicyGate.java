import java.util.Locale;

public class MiawPolicyGate {
    public static void main(String[] args) {
        if (args.length < 13) {
            System.out.println("{\"action\":\"MONITOR\",\"score\":0,\"reason\":\"invalid_gate_args\"}");
            return;
        }

        boolean isEmpty = Boolean.parseBoolean(args[1]);
        boolean isEicar = Boolean.parseBoolean(args[2]);
        boolean knownBad = Boolean.parseBoolean(args[3]);
        boolean knownSafe = Boolean.parseBoolean(args[4]);
        String magic = args[5];
        double entropy = Double.parseDouble(args[6]);
        int indicatorCount = Integer.parseInt(args[7]);
        boolean whitelistedPkg = Boolean.parseBoolean(args[8]);
        String aiVerdict = args[9].toUpperCase(Locale.ROOT);
        int aiConfidence = Integer.parseInt(args[10]);
        boolean hasSmsAndOverlay = Boolean.parseBoolean(args[11]);
        boolean hasAccessibility = Boolean.parseBoolean(args[12]);

        if (knownSafe) {
            System.out.println("{\"action\":\"ALLOW\",\"score\":0,\"reason\":\"verified_safe_hash_whitelist\"}");
            return;
        }
        if (isEmpty) {
            System.out.println("{\"action\":\"CLEAN_JUNK\",\"score\":0,\"reason\":\"empty_zero_byte_file\"}");
            return;
        }
        if (knownBad || isEicar) {
            System.out.println("{\"action\":\"QUARANTINE_AUTO\",\"score\":100,\"reason\":\"confirmed_bad_signature\"}");
            return;
        }
        if (whitelistedPkg && !hasAccessibility && !hasSmsAndOverlay) {
            System.out.println("{\"action\":\"ALLOW\",\"score\":5,\"reason\":\"whitelisted_system_package\"}");
            return;
        }

        int score = 0;
        if (hasAccessibility) score += 35;
        if (hasSmsAndOverlay) score += 35;
        if ("dex".equals(magic) || "script".equals(magic) || "elf".equals(magic)) score += 15;
        if (indicatorCount >= 3) {
            score += 20;
        } else if (indicatorCount >= 1) {
            score += 10;
        }
        if (entropy > 7.2 && !"zip_apk".equals(magic)) {
            score += 15;
        }

        if ("BAHAYA".equals(aiVerdict)) {
            score += (aiConfidence >= 85) ? 35 : 20;
        } else if ("MENCURIGAKAN".equals(aiVerdict)) {
            score += 15;
        } else if ("AMAN".equals(aiVerdict) && aiConfidence >= 80) {
            score -= 25;
        }

        if (score < 0) score = 0;
        if (score > 100) score = 100;

        boolean multiHardSignal = (indicatorCount >= 2) || hasAccessibility || hasSmsAndOverlay;
        String action;
        String reason;

        if (score >= 75 && multiHardSignal) {
            action = "QUARANTINE_AUTO";
            reason = "high_score_multiple_confirmed_signals";
        } else if (score >= 45) {
            action = "ASK_USER";
            reason = "moderate_risk_requires_confirmation";
        } else if (score >= 20) {
            action = "MONITOR";
            reason = "low_signal_logged_only";
        } else {
            action = "ALLOW";
            reason = "clean_or_suppressed_false_positive";
        }

        System.out.println("{\"action\":\"" + action + "\",\"score\":" + score + ",\"reason\":\"" + reason + "\"}");
    }
}
