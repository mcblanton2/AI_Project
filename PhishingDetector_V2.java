import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;


public class PhishingDetector_V2 {

    private static final Path FLAGGED_SENDERS_FILE = Path.of("flagged_senders.txt");
    private static final int FLAG_THRESHOLD = 70;
    private static final int PREVIOUSLY_FLAGGED_PENALTY = 40;

    private static final List<String> PHISHING_KEYWORDS = Arrays.asList(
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
        try (Scanner scanner = new Scanner(System.in)) {
            System.out.println("------Phishing Email Detector------");

            // Takes the email of potential threat
            System.out.print("Enter the sender's email address: ");
            String senderEmail = scanner.nextLine().trim().toLowerCase();

            // Checks for proper formatting of email
            if (!isValidEmailAddress(senderEmail)) {
                System.out.println("Warning: The sender address does not appear to be valid.");
            }

            // checks if was previously flagged
            Set<String> flaggedSenders = loadFlaggedSenders();
            boolean previouslyFlagged = flaggedSenders.contains(senderEmail);

            // alerts if was previously flagged
            if (previouslyFlagged) {
                System.out.println("WARNING: This sender was flagged during a previous scan.");
            }

            System.out.println("Paste the email below.");

            // have to add "END" to end of inputted email string. 
            System.out.println("Type END on a new line when finished:");

            String emailText = readMultilineEmail(scanner);
            AnalysisResult result = analyzeEmail(emailText, previouslyFlagged);

            // Prints outputs results
            System.out.println("\n-----Analysis Results-----");
            System.out.println("Sender: " + senderEmail);
            System.out.println("Risk score: " + result.score() + "/100");

            if (!result.reasons().isEmpty()) {
                System.out.println("Reasons:");
                for (String reason : result.reasons()) {
                    System.out.println("- " + reason);
                }
            }

            if (result.score() >= FLAG_THRESHOLD) {
                System.out.println("Result: HIGH RISK - Likely phishing email.");

                if (addFlaggedSender(senderEmail, flaggedSenders)) {
                    System.out.println("The sender was added to the flagged sender list.");
                } else {
                    System.out.println("The sender was already on the flagged sender list.");
                }
            } else if (result.score() >= 40) {
                System.out.println("Result: MEDIUM RISK - Suspicious email.");
            } else {
                System.out.println("Result: LOW RISK - No strong phishing indicators found.");
            }
        } catch (IOException exception) {
            System.out.println("Could not access the flagged sender file: " + exception.getMessage());
        }
    }

    /* Grades email content by red flags, commonly found in a phishing email, 
    gives them a score, gives a cumulative score, and checks if sender was 
    previously flagged and will penalize based on that. */
    public static AnalysisResult analyzeEmail(String emailText, boolean previouslyFlagged) {
        int score = 0;
        List<String> reasons = new ArrayList<>();
        String lowerText = emailText.toLowerCase();

        if (previouslyFlagged) {
            score += PREVIOUSLY_FLAGGED_PENALTY;
            reasons.add("Sender was flagged during a previous scan (+"
                    + PREVIOUSLY_FLAGGED_PENALTY + ")");
        }

        for (String keyword : PHISHING_KEYWORDS) {
            if (lowerText.contains(keyword)) {
                score += 10;
                reasons.add("Suspicious phrase: \"" + keyword + "\" (+10)");
            }
        }

        if (lowerText.contains("password")) {
            score += 15;
            reasons.add("Mentions or requests a password (+15)");
        }

        if (lowerText.contains("bit.ly")
                || lowerText.contains("tinyurl")
                || lowerText.contains("t.co")) {
            score += 15;
            reasons.add("Contains a shortened URL (+15)");
        }

        List<String> urls = extractUrls(emailText);
        if (!urls.isEmpty()) {
            reasons.add("Contains " + urls.size() + " URL(s)");
        }

        for (String url : urls) {
            if (url.toLowerCase().startsWith("http://")) {
                score += 10;
                reasons.add("Uses an unencrypted HTTP link: " + url + " (+10)");
            }

            if (url.contains("@")) {
                score += 15;
                reasons.add("URL contains an @ symbol, which can disguise its destination (+15)");
            }
        }

        return new AnalysisResult(Math.min(score, 100), reasons);
    }

    public static List<String> extractUrls(String emailText) {
        List<String> urls = new ArrayList<>();
        Pattern pattern = Pattern.compile(
                "https?://[^\\s<>\"']+",
                Pattern.CASE_INSENSITIVE
        );

        Matcher matcher = pattern.matcher(emailText);

        while (matcher.find()) {
            String url = matcher.group().replaceAll("[.,;!?)]$", "");
            urls.add(url);
        }

        return urls;
    }
    // reads the email section, until it reads an "END"
    private static String readMultilineEmail(Scanner scanner) {
        StringBuilder emailBuilder = new StringBuilder();

        while (scanner.hasNextLine()) {
            String line = scanner.nextLine();

            if (line.equalsIgnoreCase("END")) {
                break;
            }

            emailBuilder.append(line).append(System.lineSeparator());
        }

        return emailBuilder.toString();
    }

    private static Set<String> loadFlaggedSenders() throws IOException {
        Set<String> senders = new HashSet<>();

        // checks if the file is created to store emails.
        if (!Files.exists(FLAGGED_SENDERS_FILE)) {
            return senders;
        }

        // reads the "Flagged_Senders_File," and adds valid email address to the Senders collection.
        for (String line : Files.readAllLines(FLAGGED_SENDERS_FILE)) {
            String sender = line.trim().toLowerCase();
            if (!sender.isBlank()) {
                senders.add(sender);
            }
        }

        return senders;
    }

    private static boolean addFlaggedSender(String senderEmail, Set<String> flaggedSenders) throws IOException {
        // prevents duplicate, or blanks
        if (senderEmail.isBlank() || flaggedSenders.contains(senderEmail)) {
            return false;
        }

        // Writes the email to the file
        Files.writeString(
                FLAGGED_SENDERS_FILE,
                senderEmail + System.lineSeparator(),
                StandardOpenOption.CREATE,
                StandardOpenOption.APPEND
        );

        flaggedSenders.add(senderEmail);
        return true;
    }

    // checks in the format of combo of numbers and letters concat "@" alphanumeric concat '.' then alphanumeric 
    // so EX. name@mailservice.com
    private static boolean isValidEmailAddress(String emailAddress) {
        return emailAddress.matches(
                "^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}$"
        );
    }

    // using "public record" to be able to return multiple value types.
    // will return the score, and the reason(s)
    public record AnalysisResult(int score, List<String> reasons) {
    }
}
