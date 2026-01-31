import time
import threading
from collections import defaultdict, deque


class Logger:
    def __init__(
        self,
        log_path,
        anomaly_threshold,
        EMA_threshold,
        IF_threshold,
        logged_avg_interval,
    ):
        self.log = open(log_path, "w", buffering=1)  # line-buffered
        self.anomaly_threshold = anomaly_threshold
        self.logged_avg_interval = logged_avg_interval

        self.models = ["EMA", "IF"]

        self.models_thresholds = dict()
        self.models_thresholds["EMA"] = EMA_threshold
        self.models_thresholds["IF"] = IF_threshold

        self.last_logged_avg_time = time.time()
        self.score_sum = 0.0
        self.score_count = 0
        self.models_scores_sum = defaultdict(int)
        self.models_scores_count = defaultdict(int)

    def log_score(self, model, pid, cmd, cluster_id, score):
        now = time.time()

        self.models_scores_sum[model] += score
        self.models_scores_count[model] += 1

        if score >= self.models_thresholds[model]:
            self.log.write(
                f"[SCORE - {model}] ts={now:.3f} "
                f"pid={pid} cmd={cmd} "
                f"cluster={cluster_id} "
                f"score={score:.4f}\n"
            )

    def log_anomaly(self, pid, cmd, cluster_id, score):
        now = time.time()

        self.score_sum += score
        self.score_count += 1

        if score > self.anomaly_threshold:
            self.log.write(
                f"[ANOMALY] ts={now:.3f} "
                f"pid={pid} cmd={cmd} "
                f"cluster={cluster_id} "
                f"score={score:.4f}\n"
            )

        self.log_stats(now)

    def log_debug(self, now, msg):
        self.log.write(f"[DEBUG] ts={now:.3f} {msg}\n")

    def log_stats(self, now):
        if now - self.last_logged_avg_time >= self.logged_avg_interval:
            if self.score_count > 0:
                avg = self.score_sum / self.score_count
                self.log.write(
                    f"[STATS] ts={now:.3f} "
                    f"avg_score={avg:.4f} "
                    f"samples={self.score_count}\n"
                )

            for model in self.models:
                if self.models_scores_count[model] > 0:
                    score_sum, score_count = (
                        self.models_scores_sum[model],
                        self.models_scores_count[model],
                    )
                    avg = score_sum / score_count
                    self.log.write(
                        f"[STATS - {model}] ts={now:.3f} "
                        f"avg_score={avg:.4f} "
                        f"samples={score_count}\n"
                    )

            # Reset window
            self.last_logged_avg_time = now
            self.score_sum = 0.0
            self.score_count = 0

    def close(self):
        self.log.close()

