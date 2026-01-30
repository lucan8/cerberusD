#include <unistd.h>
#include <stdlib.h>
#include <stdio.h>
#include <pthread.h>
#include <sys/types.h>
#include <fcntl.h>

void* run(void* args){
    printf("HELLO FROM THREAD %lu\n", pthread_self());
}

int main(){
    char* argv[2] = {"dummy.0", NULL};
    printf("Parent Pid: %d\n", getpid());
    while (1){
        pid_t pid = fork();
        if (pid == 0){
            int err = execve("dummy.o", argv, NULL);
            printf("EROR: %d", err);
        }

        pthread_t th;
        pthread_create(&th, NULL, run, NULL);
        sleep(1);
    }
}