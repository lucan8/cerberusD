#include <unistd.h>
#include <stdio.h>

int main(){
    char* argv[2] = {"dummy.0", NULL};
    for (int i = 0; i < 2; ++i){
        if (fork() == 0){
            int err = execve("dummy", argv, NULL);
            printf("ERROR: %d", err);
        }
        printf("Created child %d\n", i);
    }

    printf("Pid: %d\n", getpid());
    while (1);
}
