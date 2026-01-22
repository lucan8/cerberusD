import time
import threading

class Logger:
    def __init__(self, log_path, threshold, logged_avg_interval):
        self.log = open(log_path, "w", buffering=1)  # line-buffered
        self.threshold = threshold
        self.logged_avg_interval = logged_avg_interval

        self.last_logged_avg_time = time.time()
        self.score_sum = 0.0
        self.score_count = 0

    def log_score(self, model, pid, cmd, cluster_id, score):
        now = time.time()

        self.score_sum += score
        self.score_count += 1

        if score > self.threshold:
            self.log.write(
                f"[ANOMALY - {model}] ts={now:.3f} "
                f"pid={pid} cmd={cmd} "
                f"cluster={cluster_id} "
                f"score={score:.4f}\n"
            )

        if now - self.last_logged_avg_time >= self.logged_avg_interval:
            if self.score_count > 0:
                avg = self.score_sum / self.score_count
                self.log.write(
                    f"[STATS] ts={now:.3f} "
                    f"avg_score={avg:.4f} "
                    f"samples={self.score_count}\n"
                )

            # Reset window
            self.last_logged_avg_time = now
            self.score_sum = 0.0
            self.score_count = 0

    def log_debug(self, now, msg):
        self.log.write(
                f"[DEBUG] ts={now:.3f} "
                f"{msg}\n"                
            )

    def close(self):
        self.log.close()