# Dependencies

## External libraries

sudo apt install uthash-dev
TODO: Add the dependencies for bpf!

# Running
To run the whole project you need to:

1. Start the trust engine with source .venv/bin/activate && cd trust && python3 load_cluster.py
2. Start the sandbox engine with cd sandbox && make run && sudo ./main.o
3. Set-up the monitor bpf hooks with cd monitor && sudo make load
4. Start the main daemon with cd daemon && make run && sudo ./main.o

Each of the above (except 3) need be in a separate shell.