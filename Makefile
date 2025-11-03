build: client server

client:
	gcc -o client client.c tema1_xdr.c tema1_clnt.c -lnsl -ltirpc -I/usr/include/tirpc

server:
	gcc -o server server.c tema1_xdr.c tema1_svc.c -lnsl -ltirpc -I/usr/include/tirpc

clean:
	rm client server
