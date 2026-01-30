#include <stdio.h>
#include <unistd.h>
int main(){
    printf("Hello from child %d!\n", getpid());
}