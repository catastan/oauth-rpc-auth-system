## Tema 1 SCD

### Specificari:

- am modificat stub-ul de server pentru:
  - parsarea argumentelor din cli
  - deschiderea/inchiderea fisierelor necesare
  - expunerea prin variabile globale a tuturor datelor necesare implementarii\
  temei in fisierul server.c

- pe langa functiile expuse de server specificate in enunt, am adaugat si\
functia "REFRESH_TOKEN" pentru a face refresh-ul automat al tokenilor de acces

- flow-ul clientului este urmatorul:
  - la citirea din fisier a unei comenzi de request:
    - se cere un token de autorizare serverului
    - se cere aprobarea token-ului de autorizare, tot serverului, el jucand\
    si rolul de end user
    - se cere token-ul de acces (si token-ul de refresh, daca este cazul)
    - daca pana aici ceva nu a mers, se afiseaza raspunsul primit de server,\
    altfel se adauga intr-un array (sau se updateaza daca deja exista) user-ul,\
    cu tokenii aferenti
  - la citirea unei comenzi de validare a actiunii:
    - se cauta id-ul primit in array-ul de useri, pentru a accesa tokenii sai
    - se cere serverului validarea actiunii
    - daca user-ul a optat pentru refresh automat al tokenului de acces,\
    in momentul in care serverul returneaza mesajul "TOKEN_EXPIRED" se apeleaza\
    functia "REFRESH_TOKEN" pentru a primi un token nou de acces, iar apoi\
    se repeta actiunea de validare

- am adaugat cate un newline la finalul fisierelor de output din teste
- arhiva contine toate fisierele necesare compilarii
