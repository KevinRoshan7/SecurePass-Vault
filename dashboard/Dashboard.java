package dashboard;

import analyzer.PasswordAnalyzer;
import analyzer.StrengthReport;
import breach.BreachChecker;
import breach.BreachResult;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import models.Credential;
import models.DashboardData;
import similarity.PasswordSimilarityDetector;
import similarity.SimilarityResult;

public class Dashboard {

    private final PasswordAnalyzer analyzer;
    private final BreachChecker breachChecker;
    private final PasswordSimilarityDetector similarityDetector;

    public Dashboard() {
        this(new PasswordAnalyzer(), new BreachChecker(), new PasswordSimilarityDetector());
    }

    public Dashboard(PasswordAnalyzer analyzer,
                     BreachChecker breachChecker,
                     PasswordSimilarityDetector similarityDetector) {
        this.analyzer = analyzer;
        this.breachChecker = breachChecker;
        this.similarityDetector = similarityDetector;
    }

    public DashboardData compileData(List<Credential> credentials) {
        if (credentials == null || credentials.isEmpty()) {
            return new DashboardData(
                    0, 0, 0, 0, 0, 0.0, 100,
                    new ArrayList<>(),
                    List.of("No credentials stored. Start by adding one!")
            );
        }

        int total = credentials.size();
        int weakCount = 0;
        int mediumCount = 0;
        int strongCount = 0;
        int breachedCount = 0;
        double totalEntropy = 0.0;

        List<StrengthReport> reports = new ArrayList<>(total);
        List<BreachResult> breaches = new ArrayList<>(total);

        for (Credential cred : credentials) {
            char[] password = cred.getPassword();
            try {
                StrengthReport report = analyzer.analyze(password);
                reports.add(report);

                if (report.getScore() < 60) {
                    weakCount++;
                } else if (report.getScore() < 80) {
                    mediumCount++;
                } else {
                    strongCount++;
                }

                totalEntropy += report.getPoolEntropy();

                BreachResult breach = breachChecker.checkPassword(password);
                breaches.add(breach);
                if (breach.isBreached()) {
                    breachedCount++;
                }
            } finally {
                Arrays.fill(password, '\0');
            }
        }

        List<SimilarityResult> similarityResults = similarityDetector.detectSimilarities(credentials);
        int score = SecurityScore.calculateScore(reports, breaches, similarityResults);

        List<String> recommendations = buildRecommendations(
                breachedCount, weakCount, similarityResults, score
        );

        double avgEntropy = totalEntropy / total;

        return new DashboardData(
                total, weakCount, mediumCount, strongCount,
                breachedCount, avgEntropy, score,
                similarityResults, recommendations
        );
    }

    private List<String> buildRecommendations(int breachedCount,
                                              int weakCount,
                                              List<SimilarityResult> similarityResults,
                                              int score) {
        List<String> recommendations = new ArrayList<>();

        if (breachedCount > 0) {
            recommendations.add(String.format(
                    "CRITICAL: %d of your passwords have been leaked in public breaches. Replace them immediately!",
                    breachedCount
            ));
        }
        if (weakCount > 0) {
            recommendations.add(String.format(
                    "You have %d weak passwords (score < 60). Replace them with secure random passwords.",
                    weakCount
            ));
        }

        long identicalCount = similarityResults.stream()
                .filter(s -> s.getSimilarityPercentage() >= 99.99)
                .count();

        if (identicalCount > 0) {
            recommendations.add(String.format(
                    "Identical password reuse detected in %d credential pairs. Ensure each account has a unique password.",
                    identicalCount
            ));
        } else if (!similarityResults.isEmpty()) {
            recommendations.add("Pattern variations detected (similar passwords). Use completely distinct phrases for each website.");
        }

        if (score >= 90) {
            recommendations.add("Excellent! Your overall vault security hygiene is strong.");
        } else if (score >= 70) {
            recommendations.add("Good. Secure the highlighted weak passwords to reach a perfect score.");
        } else {
            recommendations.add("WARNING: Your vault is in a high-risk security state. Address breaches and duplicates immediately.");
        }

        return recommendations;
    }
}
