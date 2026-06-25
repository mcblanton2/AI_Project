import java.util.*;

public class PhishingDetector {

    private static final List<String> phishingKeywords = Arrays.asList(
            "urgent",
            "verify your account",
            "password expired",
            "click here",
            "login immediately",
            "account suspended",
            "confirm your identity",
            "limited time",
            "unauthorized access",
            "update payment"
    );

    public static void main(String[] args) {
        Scanner scanner = new Scanner(System.in);

        System.out.println("=== AI-Based Phishing Email Detector ===");
        System.out.println("Paste the email text below:");
        String emailText = scanner.nextLine();

        int score = analyzeEmail(emailText);

        System.out.println("\nPhishing Risk Score: " + score + "/100");

        if (score >= 70) {
            System.out.println("Result: HIGH RISK - Likely phishing email.");
        } else if (score >= 40) {
            System.out.println("Result: MEDIUM RISK - Suspicious email.");
        } else {
            System.out.println("Result: LOW RISK - Probably safe.");
        }

        scanner.close();
    }

    public static int analyzeEmail(String emailText) {
        int score = 0;
        String lowerText = emailText.toLowerCase();

        for (String keyword : phishingKeywords) {
            if (lowerText.contains(keyword)) {
                score += 10;
            }
        }

        if (lowerText.contains("http://")) {
            score += 15;
        }

        if (lowerText.contains("bit.ly") || lowerText.contains("tinyurl")) {
            score += 20;
        }

        if (lowerText.contains("password") && lowerText.contains("login")) {
            score += 15;
        }

        if (lowerText.contains("bank") && lowerText.contains("verify")) {
            score += 15;
        }

        return Math.min(score, 100);
    }
}