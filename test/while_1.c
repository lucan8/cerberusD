#include <unistd.h>
#include <stdio.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <stdlib.h>
int main(){
    printf("PID: %d\n", getpid());
    char x[10];

    // Don't make this too large or you are going to waste all your memory and freeze your computer!
    // Also don't run this forever!
    int malloc_count = 100;
    while (1){
        x[0] = 1;
        
        char* y;
        if (malloc_count-- > 0)
            y = malloc(sizeof(char));

        int fd1 = openat("while_1.o", O_RDONLY);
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
        
    }
    
}