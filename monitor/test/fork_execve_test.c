#include <unistd.h>
#include <stdlib.h>
#include <stdio.h>
int main(){
    char* argv[2] = {"dummy", NULL};
    for (int i = 0; i < 10; ++i){
        if (fork() == 0){
            int err = execve("dummy", argv, NULL);
        }
        printf("Created child %d\n", i);
    }
}