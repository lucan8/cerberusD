#include <stdbool.h>
#include <unistd.h>
#include <stdio.h>

int main(){
    char* argv[2] = {"./bin/dummy", NULL};
    int boss_pid = 0;
    while (true) {
        printf("Parent PID: %d\n", boss_pid);
        if (fork() == 0){
            int err = execve("./bin/dummy", argv, NULL);
            printf("ERROR: %d", err);
        } else {
            boss_pid = getpid();
        }
        printf("Created child\n");
    }

    printf("Pid: %d\n", getpid());
}