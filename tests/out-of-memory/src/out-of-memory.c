#include <unistd.h>
#include <stdio.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <stdlib.h>
#include <string.h>

int main(){
    printf("PID: %d\n", getpid());
    char x[10];

    // Don't make this too large or you are going to waste all your memory
    // and freeze your computer! Also don't run this forever!

    int malloc_count = 100;
    size_t chunk_size = 50 * 1024 * 1024; // 50MB per step

    while (1){
        x[0] = 1;

        char* memory = malloc(chunk_size);
        if (memory == NULL) {
            perror("malloc failed");
            return 1;
        }

        // IMPORTANT: We must write to the memory to "fault" the pages into RSS
        // memset ensures every page in this chunk is backed by physical RAM
        memset(memory, 1, chunk_size);

        if (memory[0] + memory[chunk_size - 1] > 0) {
            // Just a dummy check
        }
        int fd1 = open("./bin/out-of-memory", O_RDONLY);
        if (fd1 < 0){
            perror("open");
        }
        if (read(fd1, x, sizeof(x)) < 0)
            perror("read");

        int fd2 = open("sus.txt", O_WRONLY|O_CREAT,  S_IRUSR | S_IWUSR);
        if (write(fd2, x, sizeof(x)) < 0){
            perror("write");
        }

        close(fd1);
        close(fd2);
        sleep(1);
    }
}