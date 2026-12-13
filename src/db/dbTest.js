import  {pool}  from '../db/postgress.js';

  const result = await pool.query(
    'SELECT * FROM user_avatar WHERE user_id = $1',
    ['42848203-5ef4-4e98-801b-dd5a38b446b7']
  );

  console.log(result)